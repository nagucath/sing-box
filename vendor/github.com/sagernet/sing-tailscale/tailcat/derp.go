package tailcat

import (
	"cmp"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/sing-tailscale/derp"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

const DefaultDERPMapURL = "https://tailcat.dev/derpmap.json"

const (
	derpMapMaxAge        = time.Hour
	derpMapRetryInterval = time.Minute
	derpMapMaxSize       = 8 << 20
	derpMapTimeout       = 10 * time.Second
)

type DERPOptions struct {
	Region     *derp.Region
	MapURL     string
	RegionID   int
	HTTPClient *http.Client
}

type derpSource struct {
	logger    logger.ContextLogger
	mode      string
	url       string
	regionID  int
	client    *http.Client
	access    sync.Mutex
	region    *derp.Region
	etag      string
	fetched   time.Time
	attempted time.Time
}

func newDERPSource(options DERPOptions, mode string, environment Environment) (*derpSource, error) {
	if options.Region != nil {
		if options.MapURL != "" || options.RegionID != 0 || options.HTTPClient != nil {
			return nil, E.New("static DERP region conflicts with DERP map")
		}
		err := validateRegion(options.Region, options.Region.RegionID)
		if err != nil {
			return nil, err
		}
		return &derpSource{regionID: options.Region.RegionID, region: options.Region}, nil
	}
	if options.RegionID <= 0 {
		return nil, E.New("missing DERP region")
	}
	client := options.HTTPClient
	if client == nil {
		client = &http.Client{Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				return environment.DERPDialer.DialContext(ctx, network, M.ParseSocksaddr(address))
			},
			TLSClientConfig: environment.TLSConfig,
			IdleConnTimeout: time.Minute,
		}}
	}
	return &derpSource{
		logger:   environment.Logger,
		mode:     mode,
		url:      cmp.Or(options.MapURL, DefaultDERPMapURL),
		regionID: options.RegionID,
		client:   client,
	}, nil
}

func validateRegion(region *derp.Region, regionID int) error {
	if regionID <= 0 || region.RegionID != regionID || len(region.Nodes) == 0 || slices.Contains(region.Nodes, nil) {
		return E.New("invalid DERP region ", regionID)
	}
	return nil
}

func (d *derpSource) resolve(ctx context.Context) (*derp.Region, error) {
	d.access.Lock()
	defer d.access.Unlock()
	if d.url == "" || time.Since(d.fetched) < derpMapMaxAge {
		return d.region, nil
	}
	err := d.fetch(ctx)
	d.attempted = time.Now()
	if err != nil {
		if d.region == nil {
			return nil, E.Cause(err, "fetch DERP map")
		}
		d.logger.Warn(E.Cause(err, "refresh DERP map"))
	}
	return d.region, nil
}

func (d *derpSource) next() time.Duration {
	d.access.Lock()
	defer d.access.Unlock()
	return max(time.Until(d.fetched.Add(derpMapMaxAge)), time.Until(d.attempted.Add(derpMapRetryInterval)))
}

func (d *derpSource) fetch(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, derpMapTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, d.url, nil)
	if err != nil {
		return err
	}
	request.Header.Set("Tailcat-Mode", d.mode)
	if d.etag != "" && d.region != nil {
		request.Header.Set("If-None-Match", d.etag)
	}
	response, err := d.client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotModified && d.region != nil {
		d.fetched = time.Now()
		return nil
	}
	if response.StatusCode != http.StatusOK {
		return E.New("unexpected status: ", response.Status)
	}
	var regionMap derp.Map
	err = json.NewDecoder(io.LimitReader(response.Body, derpMapMaxSize)).Decode(&regionMap)
	if err != nil {
		return E.Cause(err, "decode DERP map")
	}
	region := regionMap.Regions[d.regionID]
	if region == nil {
		return E.New("DERP region ", d.regionID, " not found in ", d.url)
	}
	err = validateRegion(region, d.regionID)
	if err != nil {
		return E.Cause(err, d.url)
	}
	d.region = region
	d.etag = response.Header.Get("ETag")
	d.fetched = time.Now()
	return nil
}
