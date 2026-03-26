package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/proxy"
)

type Config struct {
	Telegram struct {
		BotToken string `json:"bot_token"`
		ChatID   string `json:"chat_id"`
	} `json:"telegram"`
	Settings struct {
		Threads            int     `json:"threads"`
		Timeout            int     `json:"timeout"`
		SendIntervalHours float64 `json:"send_interval_hours"`
		// Optional: allow overriding protocols
		Protocols []string `json:"protocols"`
	} `json:"settings"`
}

type SiteURL struct {
	Name string
	URL  string
}

type LiveInfo struct {
	Count int
	File  string
}

var (
	IPPortRE = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}:\d{1,5}\b`)
)

var (
	USER_AGENTS = []string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",
	}

	CHECK_URLS = map[string][]SiteURL{
		"HTTPS": {
			{Name: "Google", URL: "https://www.google.com"},
			{Name: "Cloudflare", URL: "https://1.1.1.1"},
			{Name: "YouTube", URL: "https://www.youtube.com"},
		},
		"SOCKS4": {
			{Name: "Google", URL: "https://www.google.com"},
			{Name: "httpbin", URL: "http://httpbin.org/ip"},
		},
		"SOCKS5": {
			{Name: "Google", URL: "https://www.google.com"},
			{Name: "httpbin", URL: "http://httpbin.org/ip"},
			{Name: "Cloudflare", URL: "https://1.1.1.1"},
		},
	}

	API_SOURCES = []string{
		// ==================== ORIGINAL GO SOURCES ====================
		"https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&timeout=10000&country=all",
		"https://api.proxyscrape.com/v2/?request=displayproxies&protocol=https&timeout=10000&country=all",
		"https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks4&timeout=10000&country=all",
		"https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks5&timeout=10000&country=all",
		"https://api.proxyscrape.com/v3/free-proxy-list/get?request=displayproxies&proxy_format=protocolipport&format=text&timeout=10000",
		"https://www.proxy-list.download/api/v1/get?type=http",
		"https://www.proxy-list.download/api/v1/get?type=https",
		"https://www.proxy-list.download/api/v1/get?type=socks4",
		"https://www.proxy-list.download/api/v1/get?type=socks5",
		"https://www.proxy-list.download/api/v1/get?type=all",
		"https://proxylist.geonode.com/api/proxy-list?limit=5000&page=1&sort_by=lastChecked&sort_type=desc",
		"https://proxylist.geonode.com/api/proxy-list?protocols=http,https&limit=1000",
		"https://proxylist.geonode.com/api/proxy-list?protocols=socks4,socks5&limit=1000",
		"https://proxylist.geonode.com/api/proxy-list?limit=1000&page=1&sort_by=lastChecked&sort_type=desc&protocols=http",
		"https://proxylist.geonode.com/api/proxy-list?limit=1000&page=1&sort_by=lastChecked&sort_type=desc&protocols=socks4",
		"https://proxylist.geonode.com/api/proxy-list?limit=1000&page=1&sort_by=lastChecked&sort_type=desc&protocols=socks5",
		"https://proxylist.geonode.com/api/proxy-list?protocols=https",
		"https://geonode.com/free-proxy-list/json",
		"https://geonode.com/free-proxy-list/txt",
		"https://spys.me/proxy.txt",
		"https://spys.me/socks.txt",
		"http://spys.me/proxy.txt",
		"http://spys.me/socks.txt",
		"http://spys.me/api/proxies",
		"https://spys.me/api/proxies",
		"https://api.openproxy.space/free-proxy-list?format=txt&limit=2000",
		"https://api.openproxy.space/free-proxy-list?protocol=socks4&limit=1000",
		"https://api.openproxy.space/free-proxy-list?protocol=socks5&limit=1000",
		"https://api.openproxy.space/free-proxy-list?format=json",
		"https://api.openproxy.space/free-proxy-list?format=txt",
		"https://api.openproxy.space/list?auth=public&protocol=http",
		"https://api.openproxy.space/list?auth=public&protocol=https",
		"https://api.openproxy.space/list?auth=public&protocol=socks4",
		"https://api.openproxy.space/list?auth=public&protocol=socks5",
		"https://pubproxy.com/api/proxy?format=txt&limit=500",
		"https://pubproxy.com/api/proxy?type=socks4&limit=300",
		"https://pubproxy.com/api/proxy?type=socks5&limit=300",
		"https://pubproxy.com/api/proxy?type=http",
		"https://pubproxy.com/api/proxy?type=https",
		"https://pubproxy.com/api/proxy?type=socks4",
		"https://pubproxy.com/api/proxy?type=socks5",
		"https://pubproxy.com/api/proxy?format=json",
		"https://pubproxy.com/api/proxy?format=txt",

		// ==================== PROXYSCRAPE FAMILY ====================
		"https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&timeout=5000&country=all",
		"https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks4&timeout=5000&country=all",
		"https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks5&timeout=5000&country=all",
		"https://api.proxyscrape.com/proxy?timeout=5000&protocol=http",
		"https://api.proxyscrape.com/proxy?timeout=5000&protocol=https",
		"https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&timeout=10000&country=all&ssl=all&anonymity=all",
		"https://api.proxyscrape.com/v4/free-proxy-list/get?format=text&protocol=http&proxy_format=ipport&request=display_proxies&timeout=5000",
		"https://api.proxyscrape.com/v4/free-proxy-list/get?format=text&protocol=https&proxy_format=ipport&request=display_proxies&timeout=5000",
		"https://api.proxyscrape.com/v4/free-proxy-list/get?format=text&protocol=socks4&proxy_format=ipport&request=display_proxies&timeout=5000",
		"https://api.proxyscrape.com/v4/free-proxy-list/get?format=text&protocol=socks5&proxy_format=ipport&request=display_proxies&timeout=5000",

		// ==================== PROXYSCAN.IO FAMILY ====================
		"https://www.proxyscan.io/download?type=http",
		"https://www.proxyscan.io/download?type=https",
		"https://www.proxyscan.io/download?type=socks4",
		"https://www.proxyscan.io/download?type=socks5",
		"https://www.proxyscan.io/api/proxy?format=json&type=http",
		"https://www.proxyscan.io/api/proxy?format=json&type=https",
		"https://www.proxyscan.io/api/proxy?format=txt&type=http",
		"https://www.proxyscan.io/api/proxy?format=txt&type=https",

		// ==================== PROXYLIST.TO FAMILY ====================
		"https://api.proxylist.to/?type=https",
		"https://api.proxylist.to/http",
		"https://api.proxylist.to/socks4",
		"https://api.proxylist.to/socks5",
		"https://api.proxylist.to/all",

		// ==================== RAWPROXYLIST FAMILY ====================
		"https://rawproxylist.com/proxyapi?type=http",
		"https://rawproxylist.com/proxyapi?type=https",
		"https://rawproxylist.com/proxyapi?type=socks4",
		"https://rawproxylist.com/proxyapi?type=socks5",
		"https://rawproxylist.com/proxyapi?type=all",

		// ==================== FREE-PROXY-LIST FAMILY ====================
		"https://free-proxy-list.net/api/proxy-list",
		"https://free-proxy-list.net/api/proxy-list-http",
		"https://free-proxy-list.net/api/proxy-list-https",
		"https://free-proxy-list.net/api/proxy-list-socks",
		"https://free-proxy-list.net/api/proxy-list-anonymous",
		"https://free-proxy-list.net/api/proxy-list-elite",

		// ==================== PROXYDB FAMILY ====================
		"https://proxydb.net/?protocol=http&anon=1",
		"https://proxydb.net/?protocol=https&anon=1&type=elite",
		"https://proxydb.net/?protocol=socks4&anon=1",
		"https://proxydb.net/?protocol=socks5&anon=1",
		"https://proxydb.net/api/proxy?format=json",
		"https://proxydb.net/api/proxy?format=txt",

		// ==================== PROXIFLY FAMILY ====================
		"https://proxifly.dev/api/proxies?https=true",
		"https://proxifly.dev/api/proxies?http=true",
		"https://proxifly.dev/api/free.json",
		"https://proxifly.dev/api/free.txt",

		// ==================== GETPROXYLIST FAMILY ====================
		"https://api.getproxylist.com/proxy?protocol[]=http",
		"https://api.getproxylist.com/proxy?protocol[]=https",
		"https://api.getproxylist.com/proxy?protocol[]=socks4",
		"https://api.getproxylist.com/proxy?protocol[]=socks5",
		"https://api.getproxylist.com/proxy?anonimity[]=high",
		"https://getproxylist.com/api/proxy?protocol=https",

		// ==================== GIMMEPROXY FAMILY ====================
		"https://gimmeproxy.com/api/getProxy?protocol=http",
		"https://gimmeproxy.com/api/getProxy?protocol=https",
		"https://gimmeproxy.com/api/getProxy?anonimity=high",

		// ==================== MULTIPROXY FAMILY ====================
		"https://multiproxy.org/txt_all/proxy.txt",
		"https://multiproxy.org/cgi-bin/checkproxy.pl?action=list",
		"https://multiproxy.org/json/proxy.json",

		// ==================== PROXYNOVA FAMILY ====================
		"https://www.proxynova.com/proxy-server-list/",
		"https://www.proxynova.com/proxy-server-list/json/",
		"https://www.proxynova.com/proxy-server-list/txt/",
		"https://api.proxynova.com/proxylist/proxies.json",

		// ==================== PROXYGATHER FAMILY ====================
		"https://www.proxygather.com/proxylist.json",
		"https://www.proxygather.com/proxylist.txt",
		"https://www.proxygather.com/api/proxy",

		// ==================== PROXYCHECKER FAMILY ====================
		"https://api.proxychecker.com/v1/proxies?type=http",
		"https://api.proxychecker.com/v1/proxies?format=json",

		// ==================== PROXYRADAR FAMILY ====================
		"https://api.proxyradar.com/v1/proxies?type=http",
		"https://api.proxyradar.com/v1/proxies?anonimity=high",

		// ==================== PROXYORBIT FAMILY ====================
		"https://proxyorbit.com/api/proxies?type=http",
		"https://proxyorbit.com/api/proxies?format=json",

		// ==================== PROXYFISH FAMILY ====================
		"https://www.proxyfish.com/proxies.json",
		"https://www.proxyfish.com/proxies.txt",

		// ==================== OTHER API FAMILIES ====================
		"https://proxy-hunter.com/api/proxies?type=http",
		"https://api.proxyfire.net/v1/proxies?protocol=http",
		"https://api.proxymania.com/proxies.json",
		"https://api.proxymania.com/proxies.txt",
		"https://api.proxyninja.com/proxies?type=http",
		"https://proxy.webshare.io/api/v2/proxy/list/",
		"https://proxy.webshare.io/api/v2/proxy/list/?format=json",
		"https://proxy.webshare.io/api/v2/proxy/list/?format=txt",
		"https://api.freeproxy.world/v1/proxies?type=http",
		"https://api.freeproxy.world/v1/proxies?type=https",
		"https://api.freeproxy.world/v1/proxies?format=json",
		"https://api.proxidize.com/v1/proxies?protocol=http",
		"https://api.proxidize.com/v1/proxies?protocol=https",
		"https://api.good-proxies.ru/get?type=http",
		"https://api.good-proxies.ru/get?type=https",
		"https://api.proxyhub.me/get?type=http",
		"https://api.proxyhub.me/get?type=https",
		"https://www.coolproxy.net/proxies.json?protocol=http",
		"https://www.coolproxy.net/proxies.json?protocol=https",
		"https://api.proxylistpro.com/v1/proxies?protocol=http",
		"https://api.proxylistpro.com/v1/proxies?protocol=https",
		"https://advanced.name/freeproxy",
		"https://advanced.name/freeproxy?format=json",
		"https://advanced.name/freeproxy?format=txt",
		"https://api.spys.one/free_proxies.txt?protocol=https",
		"https://api.openproxylist.com/proxies.json",
		"https://proxylist.live/api/proxies",
		"https://api.scrapeops.io/v1/proxies?protocol=https",
		"https://api.proxiesapi.com/?auth_key=YOUR_API_KEY&protocol=https",

		// ==================== SMART PROXY APIs ====================
		"https://api.smartproxy.com/v1/proxies?type=http",
		"https://api.oxylabs.io/proxies?type=http",
		"https://api.scrapingbee.com/proxies?type=http",
		"https://api.scrapingant.com/proxies?type=http",
		"https://api.scraperapi.com/proxies?type=http",
		"https://api.zyte.com/proxies?type=http",
		"https://api.crawlera.com/proxies?type=http",
		"https://api.apify.com/proxies?type=http",
		"https://api.scrapfly.io/proxies?type=http",

		// ==================== PROXY6 / PROXYRACK / HIDEME / PREMPROXY ====================
		"https://api.proxy6.net/api/5654f4a6c0-getproxies?type=http",
		"https://www.proxyrack.com/api/free",
		"https://hideme.io/api/proxylist.php?format=json",
		"https://premproxy.com/api/proxy-list.json",
		"https://api.proxyping.xyz/proxies?format=json",
		"https://free-proxy.lol/api/proxies?format=json",

		// ==================== JSON APIs ====================
		"https://proxyspace.pro/http.json",
		"https://proxyspace.pro/socks4.json",
		"https://proxyspace.pro/socks5.json",
		"https://proxyspace.pro/https.json",
		"https://proxyspace.pro/all.json",
		"https://api.openproxylist.xyz/proxies.json",
		"https://api.openproxylist.com/proxies.json",
		"https://api.openproxylist.icu/proxies.json",

		// ==================== GITHUB JSON APIs ====================
		"https://raw.githubusercontent.com/monosans/proxy-list/main/proxies.json",
		"https://raw.githubusercontent.com/rdavydov/proxy-list/main/proxies.json",
		"https://raw.githubusercontent.com/roosterkid/openproxylist/main/proxies.json",
		"https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/proxies.json",
		"https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/proxies.json",
		"https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.json",
		"https://raw.githubusercontent.com/UptimerBot/proxy-list/master/proxies.json",
		"https://raw.githubusercontent.com/HyperBeats/proxy-list/main/http.json",
		"https://raw.githubusercontent.com/proxylistlive/pll-data/master/proxies.json",
		"https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/json/proxies.json",
		"https://raw.githubusercontent.com/themiralay/Proxy-List-World/main/data.json",
		"https://raw.githubusercontent.com/themiralay/Proxy-List-World/main/data-with-geolocation.json",
		"https://raw.githubusercontent.com/Bes-js/public-proxy-list/main/proxies.json",
		"https://raw.githubusercontent.com/scidam/proxy-list/main/proxy.json",
		"https://raw.githubusercontent.com/hw630590/free-proxy-list/main/proxies.json",
		"https://raw.githubusercontent.com/Hatois/free-proxy-list/main/proxies.json",

		// ==================== RAW TXT SOURCES ====================
		// --- PROXYSPACE.PRO ---
		"https://proxyspace.pro/http.txt",
		"https://proxyspace.pro/https.txt",
		"https://proxyspace.pro/socks4.txt",
		"https://proxyspace.pro/socks5.txt",
		"https://proxyspace.pro/all.txt",

		// --- OPENPROXYLIST.XYZ ---
		"https://api.openproxylist.xyz/http.txt",
		"https://api.openproxylist.xyz/https.txt",
		"https://api.openproxylist.xyz/socks4.txt",
		"https://api.openproxylist.xyz/socks5.txt",
		"https://api.openproxylist.xyz/all.txt",

		// --- TheSpeedX ---
		"https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt",
		"https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks4.txt",
		"https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt",
		"https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/all.txt",
		"https://raw.githubusercontent.com/TheSpeedX/PROXY-List/refs/heads/master/http.txt",
		"https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/https.txt",

		// --- ShiftyTR ---
		"https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/http.txt",
		"https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/https.txt",
		"https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/socks4.txt",
		"https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/socks5.txt",
		"https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/all.txt",

		// --- monosans ---
		"https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt",
		"https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/https.txt",
		"https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks4.txt",
		"https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt",
		"https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/all.txt",
		"https://raw.githubusercontent.com/monosans/proxy-list/main/proxies_geolocation/https.txt",

		// --- roosterkid ---
		"https://raw.githubusercontent.com/roosterkid/openproxylist/main/HTTPS_RAW.txt",
		"https://raw.githubusercontent.com/roosterkid/openproxylist/main/HTTPS.txt",
		"https://raw.githubusercontent.com/roosterkid/openproxylist/main/SOCKS4.txt",
		"https://raw.githubusercontent.com/roosterkid/openproxylist/main/SOCKS5.txt",
		"https://raw.githubusercontent.com/roosterkid/openproxylist/main/all.txt",

		// --- jetkai ---
		"https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies-http.txt",
		"https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies-https.txt",
		"https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies-socks4.txt",
		"https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies-socks5.txt",
		"https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies.txt",
		"https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/http.txt",
		"https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/https.txt",

		// --- hookzof ---
		"https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt",
		"https://raw.githubusercontent.com/hookzof/socks5_list/master/http.txt",
		"https://raw.githubusercontent.com/hookzof/socks5_list/master/socks4.txt",
		"https://raw.githubusercontent.com/hookzof/socks5_list/master/socks5.txt",
		"https://raw.githubusercontent.com/hookzof/socks5_list/master/all.txt",

		// --- rdavydov ---
		"https://raw.githubusercontent.com/rdavydov/proxy-list/main/proxies/https.txt",
		"https://raw.githubusercontent.com/rdavydov/proxy-list/main/proxies/socks4.txt",
		"https://raw.githubusercontent.com/rdavydov/proxy-list/main/proxies/socks5.txt",
		"https://raw.githubusercontent.com/rdavydov/proxy-list/main/proxies/all.txt",
		"https://raw.githubusercontent.com/rdavydov/proxy-list/main/proxies_anonymous/https.txt",
		"https://raw.githubusercontent.com/rdavydov/proxy-list/main/proxies_elite/https.txt",
		"https://raw.githubusercontent.com/rdavydov/proxy-list/main/proxies_geolocation/https.txt",

		// --- mmpx12 ---
		"https://raw.githubusercontent.com/mmpx12/proxy-list/master/http.txt",
		"https://raw.githubusercontent.com/mmpx12/proxy-list/master/https.txt",
		"https://raw.githubusercontent.com/mmpx12/proxy-list/master/socks4.txt",
		"https://raw.githubusercontent.com/mmpx12/proxy-list/master/socks5.txt",

		// --- vakhov ---
		"https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/http.txt",
		"https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/https.txt",
		"https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/socks4.txt",
		"https://raw.githubusercontent.com/vakhov/fresh-proxy-list/master/socks5.txt",

		// --- prxchk ---
		"https://raw.githubusercontent.com/prxchk/proxy-list/main/https.txt",
		"https://raw.githubusercontent.com/prxchk/proxy-list/main/https_anonymous.txt",

		// --- proxy4parsing ---
		"https://raw.githubusercontent.com/proxy4parsing/proxy-list/main/https.txt",

		// --- B4RC0DE-TM ---
		"https://raw.githubusercontent.com/B4RC0DE-TM/proxy-list/main/HTTP.txt",
		"https://raw.githubusercontent.com/B4RC0DE-TM/proxy-list/main/SOCKS4.txt",
		"https://raw.githubusercontent.com/B4RC0DE-TM/proxy-list/main/SOCKS5.txt",
		"https://raw.githubusercontent.com/B4RC0DE-TM/proxy-list/main/socks4.txt",
		"https://raw.githubusercontent.com/B4RC0DE-TM/proxy-list/main/socks5.txt",
		"https://raw.githubusercontent.com/B4RC0DE-TM/proxy-list/main/all.txt",

		// --- Zaeem20 ---
		"https://raw.githubusercontent.com/Zaeem20/FREE_PROXIES_LIST/master/http.txt",
		"https://raw.githubusercontent.com/Zaeem20/FREE_PROXIES_LIST/master/https.txt",
		"https://raw.githubusercontent.com/Zaeem20/FREE_PROXIES_LIST/master/socks4.txt",
		"https://raw.githubusercontent.com/Zaeem20/FREE_PROXIES_LIST/master/socks5.txt",
		"https://raw.githubusercontent.com/Zaeem20/FREE_PROXIES_LIST/master/all.txt",

		// --- hendrikbgr ---
		"https://raw.githubusercontent.com/hendrikbgr/Free-Proxy-Repo/master/proxy_list/http.txt",
		"https://raw.githubusercontent.com/hendrikbgr/Free-Proxy-Repo/master/proxy_list/https.txt",
		"https://raw.githubusercontent.com/hendrikbgr/Free-Proxy-Repo/master/proxy_list/socks4.txt",
		"https://raw.githubusercontent.com/hendrikbgr/Free-Proxy-Repo/master/proxy_list/socks5.txt",
		"https://raw.githubusercontent.com/hendrikbgr/Free-Proxy-Repo/master/proxy_list/all.txt",

		// --- opsxcq ---
		"https://raw.githubusercontent.com/opsxcq/proxy-list/master/list/https.txt",
		"https://raw.githubusercontent.com/opsxcq/proxy-list/master/list/socks4.txt",
		"https://raw.githubusercontent.com/opsxcq/proxy-list/master/list/socks5.txt",
		"https://raw.githubusercontent.com/opsxcq/proxy-list/master/list/all.txt",
		"https://raw.githubusercontent.com/opsxcq/proxy-list/master/http.txt",

		// --- junfenglab ---
		"https://raw.githubusercontent.com/junfenglab/free-proxy-list/main/list/https.txt",

		// --- proxifly ---
		"https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/https/data.txt",
		"https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks4/data.txt",
		"https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks5/data.txt",

		// --- HyperBeats ---
		"https://raw.githubusercontent.com/HyperBeats/proxy-list/main/http.txt",
		"https://raw.githubusercontent.com/HyperBeats/proxy-list/main/https.txt",
		"https://raw.githubusercontent.com/HyperBeats/proxy-list/main/socks4.txt",
		"https://raw.githubusercontent.com/HyperBeats/proxy-list/main/socks5.txt",

		// --- ALIILAPRO ---
		"https://raw.githubusercontent.com/ALIILAPRO/Proxy/main/http.txt",
		"https://raw.githubusercontent.com/ALIILAPRO/Proxy/main/https.txt",
		"https://raw.githubusercontent.com/ALIILAPRO/Proxy/main/socks4.txt",
		"https://raw.githubusercontent.com/ALIILAPRO/Proxy/main/socks5.txt",

		// --- officialputuid ---
		"https://raw.githubusercontent.com/officialputuid/KangProxy/KangProxy/https/https.txt",

		// --- saisuiu ---
		"https://raw.githubusercontent.com/saisuiu/uiu/main/free.txt",

		// --- zevtyardt ---
		"https://raw.githubusercontent.com/zevtyardt/proxy-list/main/https.txt",

		// --- mertguvencli ---
		"https://raw.githubusercontent.com/mertguvencli/http-proxy-list/main/proxy-list/data.txt",
		"https://raw.githubusercontent.com/mertguvencli/http-proxy-list/main/proxies.txt",
		"https://raw.githubusercontent.com/mertguvencli/proxy-list/main/proxies/https.txt",

		// --- proxylist-to ---
		"https://raw.githubusercontent.com/proxylist-to/proxy-list/main/https.txt",

		// --- KarboDuck ---
		"https://raw.githubusercontent.com/KarboDuck/proxy-list/main/https.txt",

		// --- iplocate ---
		"https://raw.githubusercontent.com/iplocate/free-proxy-list/main/protocols/https/https.txt",
		"https://raw.githubusercontent.com/iplocate/free-proxy-list/main/protocols/socks4/socks4.txt",
		"https://raw.githubusercontent.com/iplocate/free-proxy-list/main/protocols/socks5/socks5.txt",

		// --- yoimyomiyomi ---
		"https://raw.githubusercontent.com/yoimyomiyomi/proxylist/main/https.txt",

		// --- Bardiafa ---
		"https://raw.githubusercontent.com/Bardiafa/Proxy-Leecher/main/Raw/https.txt",

		// --- UptimerBot ---
		"https://raw.githubusercontent.com/UptimerBot/proxy-list/master/proxies/http.txt",
		"https://raw.githubusercontent.com/UptimerBot/proxy-list/master/proxies/socks4.txt",
		"https://raw.githubusercontent.com/UptimerBot/proxy-list/master/proxies/socks5.txt",
		"https://raw.githubusercontent.com/UptimerBot/proxy-list/main/proxies_https.txt",

		// --- sunny9577 ---
		"https://raw.githubusercontent.com/sunny9577/proxy-scraper/master/proxies.txt",

		// --- 7eu7d7 ---
		"https://raw.githubusercontent.com/7eu7d7/ProxyPool/master/https.txt",

		// --- Agantor ---
		"https://raw.githubusercontent.com/Agantor/proxy-list/main/http_https.txt",

		// --- binary-person ---
		"https://raw.githubusercontent.com/binary-person/proxy-list/main/https.txt",

		// --- clarketm ---
		"https://raw.githubusercontent.com/clarketm/proxy-list/master/proxy-list-raw.txt",
		"https://raw.githubusercontent.com/clarketm/proxy-list/master/proxies-https.txt",
		"https://raw.githubusercontent.com/clarketm/proxy-list/master/proxy-list.txt",

		// --- saschazesiger ---
		"https://raw.githubusercontent.com/saschazesiger/Free-Proxies/master/proxies/https.txt",

		// --- multiproxylist ---
		"https://raw.githubusercontent.com/multiproxylist/proxylist/master/https.txt",

		// --- official-proxylists ---
		"https://raw.githubusercontent.com/official-proxylists/proxy-list/main/https.txt",

		// --- MuRongPIG ---
		"https://raw.githubusercontent.com/MuRongPIG/Proxy-Master/main/http_https.txt",

		// --- RX4096 ---
		"https://raw.githubusercontent.com/RX4096/proxy-list/main/online/https.txt",

		// --- mirror.ghproxy ---
		"https://mirror.ghproxy.com/https://raw.githubusercontent.com/roosterkid/openproxylist/main/HTTPS.txt",
		"https://mirror.ghproxy.com/https://raw.githubusercontent.com/RX4096/proxy-list/main/online/https.txt",

		// --- zebbern ---
		"https://raw.githubusercontent.com/zebbern/Proxy-Scraper/main/http.txt",
		"https://raw.githubusercontent.com/zebbern/Proxy-Scraper/main/https.txt",
		"https://raw.githubusercontent.com/zebbern/Proxy-Scraper/main/socks4.txt",
		"https://raw.githubusercontent.com/zebbern/Proxy-Scraper/main/socks5.txt",

		// --- ProxyScraper/ProxyScraper ---
		"https://raw.githubusercontent.com/ProxyScraper/ProxyScraper/main/http.txt",
		"https://raw.githubusercontent.com/ProxyScraper/ProxyScraper/main/https.txt",
		"https://raw.githubusercontent.com/ProxyScraper/ProxyScraper/main/socks4.txt",
		"https://raw.githubusercontent.com/ProxyScraper/ProxyScraper/main/socks5.txt",

		// --- themiralay ---
		"https://raw.githubusercontent.com/themiralay/Proxy-List-World/main/data.txt",

		// --- hw630590 ---
		"https://raw.githubusercontent.com/hw630590/free-proxy-list/main/http.txt",
		"https://raw.githubusercontent.com/hw630590/free-proxy-list/main/https.txt",
		"https://raw.githubusercontent.com/hw630590/free-proxy-list/main/socks4.txt",
		"https://raw.githubusercontent.com/hw630590/free-proxy-list/main/socks5.txt",
		"https://raw.githubusercontent.com/hw630590/free-proxies/main/proxies/http/http.txt",
		"https://raw.githubusercontent.com/hw630590/free-proxies/main/proxies/https/https.txt",
		"https://raw.githubusercontent.com/hw630590/free-proxies/main/proxies/socks4/socks4.txt",
		"https://raw.githubusercontent.com/hw630590/free-proxies/main/proxies/socks5/socks5.txt",

		// --- Bes-js ---
		"https://raw.githubusercontent.com/Bes-js/public-proxy-list/main/proxies.txt",

		// --- scidam ---
		"https://raw.githubusercontent.com/scidam/proxy-list/main/proxy.txt",

		// --- tsprnay ---
		"https://raw.githubusercontent.com/tsprnay/proxy-lists/main/proxies.txt",

		// --- proxyserverlist ---
		"https://raw.githubusercontent.com/proxyserverlist/proxyserverlist/master/proxyserverlist.txt",

		// --- pglynn ---
		"https://raw.githubusercontent.com/pglynn/proxy-list/main/proxies.txt",

		// --- Manu-Gomez ---
		"https://raw.githubusercontent.com/Manu-Gomez/proxy-list/main/proxies.txt",
	}
)

func _configPath() string {
	base, _ := os.Executable()
	if base == "" {
		base = "."
	}
	// If running as `go run`, os.Executable can point to temp binary; use source dir instead by using current working dir.
	// In practice, you run this inside the project folder, so current dir is good enough.
	return filepath.Join(".", "config.json")
}

func loadConfig() Config {
	cfg := Config{}
	path := _configPath()
	b, err := os.ReadFile(path)
	if err != nil {
		return cfg
	}
	_ = json.Unmarshal(b, &cfg)
	return cfg
}

func isTelegramReady(cfg Config) (bool, string, string) {
	botToken := strings.TrimSpace(cfg.Telegram.BotToken)
	chatID := strings.TrimSpace(cfg.Telegram.ChatID)
	if botToken == "" || chatID == "" {
		return false, "", ""
	}
	if strings.Contains(strings.ToUpper(botToken), "YOUR_") || strings.Contains(strings.ToUpper(chatID), "YOUR_") {
		return false, "", ""
	}
	return true, botToken, chatID
}

func isValidProxy(proxyStr string) bool {
	m := IPPortRE.FindString(proxyStr)
	if m == "" || m != proxyStr {
		return false
	}
	parts := strings.Split(proxyStr, ":")
	if len(parts) != 2 {
		return false
	}
	ip := parts[0]
	portStr := parts[1]
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return false
	}
	octets := strings.Split(ip, ".")
	if len(octets) != 4 {
		return false
	}
	for _, o := range octets {
		n, err := strconv.Atoi(o)
		if err != nil || n < 0 || n > 255 {
			return false
		}
	}
	return true
}

func extractProxies(text string) []string {
	matches := IPPortRE.FindAllString(text, -1)
	out := make([]string, 0, len(matches))
	seen := make(map[string]struct{}, len(matches))
	for _, m := range matches {
		m = strings.TrimSpace(m)
		if isValidProxy(m) {
			if _, ok := seen[m]; ok {
				continue
			}
			seen[m] = struct{}{}
			out = append(out, m)
		}
	}
	return out
}

func pickUA() string {
	return USER_AGENTS[rand.Intn(len(USER_AGENTS))]
}

func scrapeAll(progress func(done, total, found int)) []string {
	// Shuffle sources like Python does.
	sources := make([]string, len(API_SOURCES))
	copy(sources, API_SOURCES)
	rand.Shuffle(len(sources), func(i, j int) { sources[i], sources[j] = sources[j], sources[i] })

	insecureTransport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	client := &http.Client{
		Transport: insecureTransport,
		Timeout:   10 * time.Second,
	}

	all := make(map[string]struct{})
	var mu sync.Mutex
	total := len(sources)
	done := 0

	jobs := make(chan string)
	wg := sync.WaitGroup{}

	workers := 40
	if total < workers {
		workers = total
	}

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for u := range jobs {
				// Fetch with a UA header (similar to the Python script).
				req, err := http.NewRequest("GET", u, nil)
				if err != nil {
					mu.Lock()
					done++
					if progress != nil {
						progress(done, total, len(all))
					}
					mu.Unlock()
					continue
				}
				req.Header.Set("User-Agent", pickUA())

				resp, err := client.Do(req)
				if err == nil && resp != nil && resp.StatusCode == 200 {
					body, _ := io.ReadAll(resp.Body)
					resp.Body.Close()
					pxs := extractProxies(string(body))
					mu.Lock()
					for _, px := range pxs {
						all[px] = struct{}{}
					}
					done++
					if progress != nil {
						progress(done, total, len(all))
					}
					mu.Unlock()
					continue
				}

				// Count as done even if request fails.
				mu.Lock()
				done++
				if progress != nil {
					progress(done, total, len(all))
				}
				mu.Unlock()
			}
		}()
	}

	go func() {
		for _, u := range sources {
			jobs <- u
		}
		close(jobs)
	}()

	wg.Wait()

	out := make([]string, 0, len(all))
	for px := range all {
		out = append(out, px)
	}
	sort.Strings(out)
	return out
}

func checkHTTPProxy(px string, targetURL string, timeoutSec int) bool {
	proxyURL, err := url.Parse("http://" + px)
	if err != nil {
		return false
	}

	transport := &http.Transport{
		Proxy: http.ProxyURL(proxyURL),
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
		},
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   time.Duration(timeoutSec) * time.Second,
	}

	req, err := http.NewRequest("GET", targetURL, nil)
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", pickUA())

	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode < 500
}

func checkSocks5(px string, targetURL string, timeoutSec int) bool {
	dialer, err := proxy.SOCKS5("tcp", px, nil, proxy.Direct)
	if err != nil {
		return false
	}

	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			// dialer doesn't take ctx; http client timeout is used as a guard.
			return dialer.Dial(network, addr)
		},
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   time.Duration(timeoutSec) * time.Second,
	}

	req, err := http.NewRequest("GET", targetURL, nil)
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", pickUA())

	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode < 500
}

func socks4Connect(proxyAddr, destHost string, destPort int, timeout time.Duration) (net.Conn, error) {
	// SOCKS4 expects an IPv4 address (unless using SOCKS4a which needs extra bytes).
	ips, err := net.LookupIP(destHost)
	if err != nil {
		return nil, err
	}
	var ip4 net.IP
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			ip4 = v4
			break
		}
	}
	if ip4 == nil {
		return nil, fmt.Errorf("no ipv4 for %s", destHost)
	}

	conn, err := net.DialTimeout("tcp", proxyAddr, timeout)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// VN=0x04, CD=0x01 (connect), DSTPORT, DSTIP, USERID="" terminated by 0x00
	portBytes := []byte{byte(destPort >> 8), byte(destPort & 0xff)}
	req := make([]byte, 0, 9+len(ip4))
	req = append(req, 0x04, 0x01)
	req = append(req, portBytes...)
	req = append(req, ip4...)
	req = append(req, 0x00) // USERID terminator
	if _, err := conn.Write(req); err != nil {
		conn.Close()
		return nil, err
	}

	// Response: VN, CD, DSTPORT, DSTIP
	resp := make([]byte, 8)
	if _, err := io.ReadFull(conn, resp); err != nil {
		conn.Close()
		return nil, err
	}
	// resp[1] == 0x5a means request granted
	if len(resp) < 2 || resp[1] != 0x5a {
		conn.Close()
		return nil, fmt.Errorf("socks4 connect rejected: cd=%#x", resp[1])
	}
	_ = conn.SetDeadline(time.Time{}) // clear deadline
	return conn, nil
}

func checkSocks4(px string, targetURL string, timeoutSec int) bool {
	parsed, err := url.Parse(targetURL)
	if err != nil {
		return false
	}
	host := parsed.Hostname()
	port := parsed.Port()
	if port == "" {
		if parsed.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	destPort, err := strconv.Atoi(port)
	if err != nil {
		return false
	}

	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			// addr contains host:port, but we already computed host/port from targetURL.
			// Keep behavior stable with fixed host.
			return socks4Connect(px, host, destPort, time.Duration(timeoutSec)*time.Second)
		},
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   time.Duration(timeoutSec) * time.Second,
	}

	req, err := http.NewRequest("GET", targetURL, nil)
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", pickUA())

	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode < 500
}

func checkProxy(px string, protocol string, timeoutSec int) (bool, string) {
	sites := CHECK_URLS[protocol]
	for _, s := range sites {
		ok := false
		switch protocol {
		case "HTTPS":
			ok = checkHTTPProxy(px, s.URL, timeoutSec)
		case "SOCKS4":
			ok = checkSocks4(px, s.URL, timeoutSec)
		case "SOCKS5":
			ok = checkSocks5(px, s.URL, timeoutSec)
		default:
			ok = checkHTTPProxy(px, s.URL, timeoutSec)
		}
		if ok {
			return true, s.Name
		}
	}
	return false, ""
}

// RealtimeWriter ghi proxy live ngay lập tức vào file, có dedup.
type RealtimeWriter struct {
	mu   sync.Mutex
	file *os.File
	seen map[string]struct{}
}

// NewRealtimeWriter tạo writer, load proxy đã có trong file để dedup.
func NewRealtimeWriter(filePath string) (*RealtimeWriter, error) {
	_ = os.MkdirAll(filepath.Dir(filePath), 0o755)
	seen := make(map[string]struct{}, 1024)

	// Load existing proxies from file to avoid duplicates across runs.
	if data, err := os.ReadFile(filePath); err == nil {
		lines := strings.Split(string(data), "\n")
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if line != "" {
				seen[line] = struct{}{}
			}
		}
	}

	// Open file in append mode.
	f, err := os.OpenFile(filePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	return &RealtimeWriter{file: f, seen: seen}, nil
}

// Add ghi proxy vào file nếu chưa có (dedup). Trả về true nếu thực sự ghi mới.
func (rw *RealtimeWriter) Add(px string) bool {
	rw.mu.Lock()
	defer rw.mu.Unlock()
	if _, ok := rw.seen[px]; ok {
		return false // đã có, bỏ qua
	}
	rw.seen[px] = struct{}{}
	_, _ = rw.file.WriteString(px + "\n")
	return true
}

// Count trả về số proxy đã lưu.
func (rw *RealtimeWriter) Count() int {
	rw.mu.Lock()
	defer rw.mu.Unlock()
	return len(rw.seen)
}

// Close đóng file.
func (rw *RealtimeWriter) Close() {
	if rw.file != nil {
		_ = rw.file.Close()
	}
}

func checkProtocolCollect(proxies []string, protocol string, threads int, timeoutSec int, writer *RealtimeWriter) []string {
	if len(proxies) == 0 {
		return nil
	}

	n := threads
	if n > len(proxies) {
		n = len(proxies)
	}
	if n > 3000 {
		n = 3000
	}
	if n < 1 {
		n = 1
	}

	jobs := make(chan string)
	out := make(chan string, n)

	var checked uint64
	var die uint64

	wg := sync.WaitGroup{}
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for px := range jobs {
				ok, _ := checkProxy(px, protocol, timeoutSec)
				atomic.AddUint64(&checked, 1)
				if ok {
					out <- px
				} else {
					atomic.AddUint64(&die, 1)
				}
			}
		}()
	}

	go func() {
		for _, px := range proxies {
			jobs <- px
		}
		close(jobs)
		wg.Wait()
		close(out)
	}()

	live := make([]string, 0)
	lastPrint := time.Now()
	total := len(proxies)
	for px := range out {
		// Lưu ngay lập tức vào file, dedup tự động
		if writer != nil {
			writer.Add(px)
		}
		live = append(live, px)
		// occasional progress printing
		if time.Since(lastPrint) > 2*time.Second {
			lastPrint = time.Now()
			c := atomic.LoadUint64(&checked)
			fmt.Printf("[CHECK %s] %d/%d | die=%d | live=%d\n", protocol, c, total, atomic.LoadUint64(&die), len(live))
		}
	}

	// Final print
	c := atomic.LoadUint64(&checked)
	fmt.Printf("[CHECK %s] done | checked=%d live=%d\n", protocol, c, len(live))
	return live
}

func scrapeFileSave(proxies []string, outPath string) error {
	f, err := os.Create(outPath)
	if err != nil {
		return err
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	for _, px := range proxies {
		_, _ = w.WriteString(px + "\n")
	}
	_ = w.Flush()
	return nil
}

func saveLiveResults(liveByProto map[string][]string, resultsDir string, ts string) map[string]LiveInfo {
	saved := make(map[string]LiveInfo)
	for _, proto := range []string{"HTTPS", "SOCKS4", "SOCKS5"} {
		pxs := liveByProto[proto]
		fname := filepath.Join(resultsDir, fmt.Sprintf("%s_LIVE_%s.txt", proto, ts))
		_ = os.MkdirAll(resultsDir, 0o755)
		f, err := os.Create(fname)
		if err != nil {
			continue
		}
		w := bufio.NewWriter(f)
		for _, px := range pxs {
			_, _ = w.WriteString(px + "\n")
		}
		_ = w.Flush()
		_ = f.Close()

		saved[proto] = LiveInfo{Count: len(pxs), File: fname}
	}
	return saved
}

func telegramSendMessage(botToken, chatID, text string) bool {
	endpoint := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", botToken)
	payload := map[string]string{
		"chat_id": chatID,
		"text":    text,
	}
	b, _ := json.Marshal(payload)
	req, err := http.NewRequest("POST", endpoint, bytes.NewReader(b))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 300
}

func telegramSendDocument(botToken, chatID, filePath string, caption string) bool {
	endpoint := fmt.Sprintf("https://api.telegram.org/bot%s/sendDocument", botToken)

	f, err := os.Open(filePath)
	if err != nil {
		return false
	}
	defer f.Close()

	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)

	_ = w.WriteField("chat_id", chatID)
	if caption != "" {
		_ = w.WriteField("caption", caption)
	}

	part, err := w.CreateFormFile("document", filepath.Base(filePath))
	if err != nil {
		return false
	}
	if _, err := io.Copy(part, f); err != nil {
		return false
	}
	_ = w.Close()

	req, err := http.NewRequest("POST", endpoint, &buf)
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", w.FormDataContentType())

	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 300
}



func main() {
	rand.Seed(time.Now().UnixNano())
	fmt.Printf("[API] Total API_SOURCES: %d\n", len(API_SOURCES))

	cfg := loadConfig()
	threads := cfg.Settings.Threads
	if threads <= 0 {
		threads = 500
	}
	timeoutSec := cfg.Settings.Timeout
	if timeoutSec <= 0 {
		timeoutSec = 8
	}
	intervalHours := cfg.Settings.SendIntervalHours
	if intervalHours <= 0 {
		intervalHours = 2
	}

	protocols := cfg.Settings.Protocols
	if len(protocols) == 0 {
		protocols = []string{"HTTPS", "SOCKS4", "SOCKS5"}
	}

	telegramReady, botToken, chatID := isTelegramReady(cfg)

	fmt.Printf("threads=%d timeout=%d interval_hours=%g telegram_ready=%v\n", threads, timeoutSec, intervalHours, telegramReady)

	base := "."
	resultsDir := filepath.Join(base, "results")
	_ = os.MkdirAll(resultsDir, 0o755)

	for {
		ts := time.Now().Format("20060102_150405")
		fmt.Printf("=== RUN %s ===\n", ts)

		var progressLast int
		progressFn := func(done, total, found int) {
			// Print occasionally to avoid spam.
			if done == 1 || done == total || done-progressLast >= 3 {
				progressLast = done
				fmt.Printf("[SCRAPE] %d/%d found=%d\n", done, total, found)
			}
		}

		proxies := scrapeAll(progressFn)
		fmt.Printf("[SCRAPE] done unique=%d\n", len(proxies))

		scrapedPath := filepath.Join(base, fmt.Sprintf("SCRAPED_PROXIES_%s.txt", ts))
		if err := scrapeFileSave(proxies, scrapedPath); err != nil {
			fmt.Printf("save scraped failed: %v\n", err)
		}

		// Tạo RealtimeWriter cho từng protocol → lưu ngay khi check xong
		writers := make(map[string]*RealtimeWriter)
		liveByProto := make(map[string][]string)
		for _, proto := range protocols {
			fname := filepath.Join(resultsDir, fmt.Sprintf("%s_LIVE_%s.txt", proto, ts))
			w, err := NewRealtimeWriter(fname)
			if err != nil {
				fmt.Printf("[WARN] cannot create writer for %s: %v\n", proto, err)
				continue
			}
			writers[proto] = w
		}

		for _, proto := range protocols {
			fmt.Printf("---- checking %s ----\n", proto)
			liveByProto[proto] = checkProtocolCollect(proxies, proto, threads, timeoutSec, writers[proto])
		}

		// Đóng tất cả writers
		saved := make(map[string]LiveInfo)
		for _, proto := range protocols {
			w := writers[proto]
			if w != nil {
				cnt := w.Count()
				fname := filepath.Join(resultsDir, fmt.Sprintf("%s_LIVE_%s.txt", proto, ts))
				w.Close()
				saved[proto] = LiveInfo{Count: cnt, File: fname}
				fmt.Printf("[SAVE] %s: %d proxies (deduped) -> %s\n", proto, cnt, fname)
			}
		}

		totalLive := 0
		for _, proto := range []string{"HTTPS", "SOCKS4", "SOCKS5"} {
			if info, ok := saved[proto]; ok {
				totalLive += info.Count
			}
		}

		msg := fmt.Sprintf("Proxy check completed: %s\nLive total: %d\n", ts, totalLive)
		for _, proto := range []string{"HTTPS", "SOCKS4", "SOCKS5"} {
			info := saved[proto]
			msg += fmt.Sprintf("- %s: %d\n", proto, info.Count)
		}
		msg += fmt.Sprintf("Saved files in: %s", resultsDir)

		if telegramReady {
			_ = telegramSendMessage(botToken, chatID, msg)
			for _, proto := range []string{"HTTPS", "SOCKS4", "SOCKS5"} {
				info := saved[proto]
				if info.Count > 0 {
					caption := fmt.Sprintf("%s LIVE: %d", proto, info.Count)
					_ = telegramSendDocument(botToken, chatID, info.File, caption)
				}
			}
		} else {
			fmt.Println("Telegram not configured -> ran once and exited.")
			return
		}

		time.Sleep(time.Duration(intervalHours * float64(time.Hour)))
	}
}
