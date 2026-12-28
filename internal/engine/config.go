package engine

import (
	"fmt"
	"net/netip"
	"time"

	"github.com/lieyan/warp-proxies/internal/store"
	"github.com/lieyan/warp-proxies/internal/warp"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/json/badoption"
)

// ErrNoAccounts is returned by BuildOptions when there are no enabled accounts.
var ErrNoAccounts = fmt.Errorf("no enabled accounts")

func accountTagPrefix(acc store.Account) string {
	if acc.EffectiveProtocol() == store.ProtocolMASQUE {
		return "masque"
	}
	return "wg"
}

func nextTag(tagCount map[string]int, baseTag string) string {
	tagCount[baseTag]++
	if tagCount[baseTag] > 1 {
		return fmt.Sprintf("%s-%d", baseTag, tagCount[baseTag])
	}
	return baseTag
}

// OutboundTagForAccount returns the sing-box outbound/endpoint tag for the account with the given ID.
// enabledAccounts must be in the same order as returned by store.GetEnabledAccounts().
// Returns "" if the account is not found in the list.
func OutboundTagForAccount(enabledAccounts []store.Account, accountID string) string {
	outerIDSet := make(map[string]bool)
	accountByID := make(map[string]store.Account)
	for _, acc := range enabledAccounts {
		accountByID[acc.ID] = acc
		if acc.GoolOuterID != "" {
			outerIDSet[acc.GoolOuterID] = true
		}
	}

	tagCount := make(map[string]int)
	for _, acc := range enabledAccounts {
		if outerIDSet[acc.ID] {
			continue
		}

		if acc.GoolOuterID != "" {
			outerAcc, outerFound := accountByID[acc.GoolOuterID]

			innerTag := nextTag(tagCount, fmt.Sprintf("%s-%s", accountTagPrefix(acc), acc.Name))
			if outerFound {
				outerTag := nextTag(tagCount, fmt.Sprintf("%s-%s-outer", accountTagPrefix(outerAcc), outerAcc.Name))
				if outerAcc.ID == accountID {
					return outerTag
				}
			}
			if acc.ID == accountID {
				return innerTag
			}
		} else {
			tag := nextTag(tagCount, fmt.Sprintf("%s-%s", accountTagPrefix(acc), acc.Name))
			if acc.ID == accountID {
				return tag
			}
		}
	}
	return ""
}

// WGTagForAccount is kept as a compatibility alias for OutboundTagForAccount.
func WGTagForAccount(enabledAccounts []store.Account, accountID string) string {
	return OutboundTagForAccount(enabledAccounts, accountID)
}

// SelectorTagsForAccounts returns the outbound/endpoint tags that should be included in the
// URLTest/Selector/RoundRobin groups. Gool outer accounts are excluded.
func SelectorTagsForAccounts(accounts []store.Account) []string {
	outerIDSet := make(map[string]bool)
	for _, acc := range accounts {
		if acc.GoolOuterID != "" {
			outerIDSet[acc.GoolOuterID] = true
		}
	}

	tagCount := make(map[string]int)
	var tags []string
	for _, acc := range accounts {
		if outerIDSet[acc.ID] {
			continue
		}
		tag := nextTag(tagCount, fmt.Sprintf("%s-%s", accountTagPrefix(acc), acc.Name))
		tags = append(tags, tag)
	}
	return tags
}

func containsTag(tags []string, target string) bool {
	for _, tag := range tags {
		if tag == target {
			return true
		}
	}
	return false
}

func fixedOutboundTag(accounts []store.Account, selectorTags []string, fixedAccountID string) string {
	if len(selectorTags) == 0 {
		return ""
	}
	if fixedAccountID == "" {
		return selectorTags[0]
	}
	tag := OutboundTagForAccount(accounts, fixedAccountID)
	if containsTag(selectorTags, tag) {
		return tag
	}
	return selectorTags[0]
}

func parseAccountAddresses(acc store.Account) ([]netip.Prefix, error) {
	ipv4, err := netip.ParsePrefix(acc.IPv4)
	if err != nil {
		return nil, fmt.Errorf("parse IPv4 for %s: %w", acc.Name, err)
	}
	addresses := []netip.Prefix{ipv4}
	if acc.IPv6 != "" {
		if ipv6, err := netip.ParsePrefix(acc.IPv6); err == nil {
			addresses = append(addresses, ipv6)
		}
	}
	return addresses, nil
}

func buildEndpointDialerOptions(detour string) option.DialerOptions {
	return option.DialerOptions{
		Detour: detour,
		AbstractDialerOptions: option.AbstractDialerOptions{
			DomainResolver: &option.DomainResolveOptions{
				Server:   "dns-endpoint",
				Strategy: option.DomainStrategy(C.DomainStrategyPreferIPv4),
			},
		},
	}
}

func buildMASQUEOutbound(acc store.Account, tag string, mtu uint32, detour string) (option.Outbound, error) {
	addresses, err := parseAccountAddresses(acc)
	if err != nil {
		return option.Outbound{}, err
	}

	endpoint := acc.Endpoint
	if endpoint == "" {
		endpoint = warp.DefaultMASQUEEndpoint
	}
	port := acc.EndpointPort
	if port == 0 {
		port = warp.DefaultMASQUEPort
	}
	sni := acc.SNI
	if sni == "" {
		sni = warp.DefaultMASQUESNI
	}

	return option.Outbound{
		Type: TypeMASQUE,
		Tag:  tag,
		Options: &MASQUEOutboundOptions{
			DialerOptions: buildEndpointDialerOptions(detour),
			Server:        endpoint,
			ServerPort:    port,
			SNI:           sni,
			PrivateKey:    acc.PrivateKey,
			PeerPublicKey: acc.PeerPublicKey,
			LocalAddress:  addresses,
			MTU:           mtu,
			Keepalive:     30 * time.Second,
			FallbackH2:    true,
		},
	}, nil
}

// buildWGEndpoint creates a sing-box v1.13+/v1.14+ WireGuardEndpointOptions entry for legacy accounts.
func buildWGEndpoint(acc store.Account, tag string, mtu uint32, detour string) (option.Endpoint, error) {
	addresses, err := parseAccountAddresses(acc)
	if err != nil {
		return option.Endpoint{}, err
	}

	endpoint := acc.Endpoint
	if endpoint == "" {
		endpoint = warp.DefaultWGEndpoint
	}
	port := acc.EndpointPort
	if port == 0 {
		port = warp.DefaultWGPort
	}

	return option.Endpoint{
		Type: C.TypeWireGuard,
		Tag:  tag,
		Options: &option.WireGuardEndpointOptions{
			DialerOptions: buildEndpointDialerOptions(detour),
			MTU:           mtu,
			Address:       addresses,
			PrivateKey:    acc.PrivateKey,
			Workers:       1,
			Peers: []option.WireGuardPeer{
				{
					Address:                     endpoint,
					Port:                        port,
					PublicKey:                   acc.PeerPublicKey,
					AllowedIPs:                  []netip.Prefix{netip.PrefixFrom(netip.IPv4Unspecified(), 0), netip.PrefixFrom(netip.IPv6Unspecified(), 0)},
					PersistentKeepaliveInterval: 25,
					Reserved:                    acc.Reserved,
				},
			},
		},
	}, nil
}

func appendAccountTunnel(acc store.Account, tag string, isOuter bool, isInner bool, detour string, endpoints *[]option.Endpoint, outbounds *[]option.Outbound) error {
	if acc.EffectiveProtocol() == store.ProtocolMASQUE {
		var mtu uint32 = 1280
		if isInner && detour != "" {
			// Inner MASQUE tunnel runs inside outer tunnel (1280 MTU), so keep inner MTU compact.
			mtu = 1200
		}
		out, err := buildMASQUEOutbound(acc, tag, mtu, detour)
		if err != nil {
			return err
		}
		*outbounds = append(*outbounds, out)
		return nil
	}

	var mtu uint32 = 1280
	if isOuter {
		mtu = 1330
	}
	ep, err := buildWGEndpoint(acc, tag, mtu, detour)
	if err != nil {
		return err
	}
	*endpoints = append(*endpoints, ep)
	return nil
}

func BuildOptions(accounts []store.Account, settings store.Settings) (*option.Options, error) {
	if len(accounts) == 0 {
		return nil, ErrNoAccounts
	}

	accountByID := make(map[string]store.Account)
	outerIDSet := make(map[string]bool)
	for _, acc := range accounts {
		accountByID[acc.ID] = acc
		if acc.GoolOuterID != "" {
			outerIDSet[acc.GoolOuterID] = true
		}
	}

	proxyHost := settings.ProxyHost
	if proxyHost == "" {
		proxyHost = "127.0.0.1"
	}
	listenAddr := badoption.Addr(netip.MustParseAddr(proxyHost))

	var inbounds []option.Inbound

	// SOCKS5 inbound
	socksOpts := &option.SocksInboundOptions{
		ListenOptions: option.ListenOptions{
			Listen:     &listenAddr,
			ListenPort: settings.SocksPort,
		},
	}
	if settings.ProxyUser != "" {
		socksOpts.Users = []auth.User{{Username: settings.ProxyUser, Password: settings.ProxyPass}}
	}
	inbounds = append(inbounds, option.Inbound{
		Type:    C.TypeSOCKS,
		Tag:     "socks-in",
		Options: socksOpts,
	})

	// HTTP Mixed inbound
	httpOpts := &option.HTTPMixedInboundOptions{
		ListenOptions: option.ListenOptions{
			Listen:     &listenAddr,
			ListenPort: settings.HTTPPort,
		},
	}
	if settings.ProxyUser != "" {
		httpOpts.Users = []auth.User{{Username: settings.ProxyUser, Password: settings.ProxyPass}}
	}
	inbounds = append(inbounds, option.Inbound{
		Type:    C.TypeMixed,
		Tag:     "http-in",
		Options: httpOpts,
	})

	var endpoints []option.Endpoint
	var outbounds []option.Outbound
	var selectorTags []string
	tagCount := make(map[string]int)

	for _, acc := range accounts {
		if outerIDSet[acc.ID] {
			continue
		}

		if acc.GoolOuterID != "" {
			outerAcc, outerFound := accountByID[acc.GoolOuterID]
			innerTag := nextTag(tagCount, fmt.Sprintf("%s-%s", accountTagPrefix(acc), acc.Name))

			if outerFound {
				outerTag := nextTag(tagCount, fmt.Sprintf("%s-%s-outer", accountTagPrefix(outerAcc), outerAcc.Name))
				if err := appendAccountTunnel(outerAcc, outerTag, true, false, "", &endpoints, &outbounds); err != nil {
					return nil, err
				}
				if err := appendAccountTunnel(acc, innerTag, false, true, outerTag, &endpoints, &outbounds); err != nil {
					return nil, err
				}
			} else {
				if err := appendAccountTunnel(acc, innerTag, false, false, "", &endpoints, &outbounds); err != nil {
					return nil, err
				}
			}

			selectorTags = append(selectorTags, innerTag)
		} else {
			tag := nextTag(tagCount, fmt.Sprintf("%s-%s", accountTagPrefix(acc), acc.Name))
			if err := appendAccountTunnel(acc, tag, false, false, "", &endpoints, &outbounds); err != nil {
				return nil, err
			}
			selectorTags = append(selectorTags, tag)
		}
	}

	if len(selectorTags) == 0 {
		return nil, ErrNoAccounts
	}

	switch settings.RotationMode {
	case "roundrobin":
		outbounds = append(outbounds, option.Outbound{
			Type:    TypeRoundRobin,
			Tag:     "proxy",
			Options: &RoundRobinOptions{Outbounds: selectorTags},
		})
	case "random", "fixed":
		defaultTag := selectorTags[0]
		if settings.RotationMode == "fixed" {
			defaultTag = fixedOutboundTag(accounts, selectorTags, settings.FixedAccountID)
		}
		selectorOpts := &option.SelectorOutboundOptions{
			Outbounds:                 selectorTags,
			Default:                   defaultTag,
			InterruptExistConnections: false,
		}
		outbounds = append(outbounds, option.Outbound{
			Type:    C.TypeSelector,
			Tag:     "proxy",
			Options: selectorOpts,
		})
	default:
		urltestOpts := &option.URLTestOutboundOptions{
			Outbounds:                 selectorTags,
			URL:                       settings.URLTestURL,
			Interval:                  badoption.Duration(time.Duration(settings.URLTestInterval) * time.Second),
			Tolerance:                 settings.URLTestTolerance,
			InterruptExistConnections: false,
		}
		outbounds = append(outbounds, option.Outbound{
			Type:    C.TypeURLTest,
			Tag:     "auto",
			Options: urltestOpts,
		})

		selTags := []string{"auto"}
		selTags = append(selTags, selectorTags...)

		selectorOpts := &option.SelectorOutboundOptions{
			Outbounds:                 selTags,
			Default:                   "auto",
			InterruptExistConnections: false,
		}
		outbounds = append(outbounds, option.Outbound{
			Type:    C.TypeSelector,
			Tag:     "proxy",
			Options: selectorOpts,
		})
	}

	// DNS configuration:
	// - "dns-endpoint": DoH via 1.1.1.1 (direct). Used ONLY by tunnel outbounds/endpoints
	//   to resolve endpoint hostnames (e.g. engage.cloudflareclient.com), preferring IPv4.
	// - "dns-proxy": UDP 1.1.1.1 through "proxy". Default resolver for proxied traffic
	//   so DNS queries traverse the encrypted WARP tunnel without leaking locally.
	dnsOpts := &option.DNSOptions{
		RawDNSOptions: option.RawDNSOptions{
			Servers: []option.DNSServerOptions{
				{
					Type: C.DNSTypeHTTPS,
					Tag:  "dns-endpoint",
					Options: &option.RemoteHTTPSDNSServerOptions{
						RemoteTLSDNSServerOptions: option.RemoteTLSDNSServerOptions{
							RemoteDNSServerOptions: option.RemoteDNSServerOptions{
								DNSServerAddressOptions: option.DNSServerAddressOptions{
									Server: "1.1.1.1",
								},
							},
						},
					},
				},
				{
					Type: C.DNSTypeUDP,
					Tag:  "dns-proxy",
					Options: &option.RemoteDNSServerOptions{
						RawLocalDNSServerOptions: option.RawLocalDNSServerOptions{
							DialerOptions: option.DialerOptions{
								Detour: "proxy",
							},
						},
						DNSServerAddressOptions: option.DNSServerAddressOptions{
							Server: "1.1.1.1",
						},
					},
				},
			},
			Final: "dns-proxy",
		},
	}

	routeOpts := &option.RouteOptions{
		Final:               "proxy",
		AutoDetectInterface: true,
	}

	var experimental *option.ExperimentalOptions
	if settings.ClashAPIPort > 0 {
		experimental = &option.ExperimentalOptions{
			ClashAPI: &option.ClashAPIOptions{
				ExternalController: fmt.Sprintf("127.0.0.1:%d", settings.ClashAPIPort),
				Secret:             settings.ClashAPISecret,
				DefaultMode:        "Rule",
			},
			CacheFile: &option.CacheFileOptions{
				Enabled: true,
			},
		}
	}

	opts := &option.Options{
		Log: &option.LogOptions{
			Level:     store.NormalizeLogLevel(settings.LogLevel),
			Timestamp: true,
		},
		Inbounds:     inbounds,
		Endpoints:    endpoints,
		Outbounds:    outbounds,
		DNS:          dnsOpts,
		Route:        routeOpts,
		Experimental: experimental,
	}

	return opts, nil
}
