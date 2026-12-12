package main

import (
	"context"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"fmt"
	qrcode "github.com/skip2/go-qrcode"
	"log"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed ui.html
var uiHTML []byte

// API is the control interface: the web panel and the command line use it.
// Reading statistics (/status, /metrics, /healthz) needs no token, as before;
// everything that shows secrets or changes something needs "Authorization: Bearer <token>".
// By default the interface listens on 127.0.0.1 only (use an SSH tunnel from outside).
type API struct {
	cfg     *Config
	store   *Store
	chk     *Checker
	core    *Core
	token   string
	refresh chan struct{}
	stats   *Collector
	logs    *LogRing
	site    *SiteServer

	mu    sync.Mutex
	fails map[string][]time.Time
}

func NewAPI(cfg *Config, st *Store, chk *Checker, core *Core, token string, refresh chan struct{}) *API {
	return &API{cfg: cfg, store: st, chk: chk, core: core, token: token, refresh: refresh, fails: map[string][]time.Time{}}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func apiErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

func (a *API) tooManyFails(ip string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	cut := time.Now().Add(-10 * time.Minute)
	keep := a.fails[ip][:0]
	for _, t := range a.fails[ip] {
		if t.After(cut) {
			keep = append(keep, t)
		}
	}
	a.fails[ip] = keep
	return len(keep) >= 10
}

// auth wraps a handler with the token check and a brake against guessing.
func (a *API) auth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r)
		if a.tooManyFails(ip) {
			apiErr(w, http.StatusTooManyRequests, fmt.Errorf("слишком много неверных попыток, подождите 10 минут"))
			return
		}
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if a.token == "" || subtle.ConstantTimeCompare([]byte(got), []byte(a.token)) != 1 {
			a.mu.Lock()
			a.fails[ip] = append(a.fails[ip], time.Now())
			a.mu.Unlock()
			apiErr(w, http.StatusUnauthorized, fmt.Errorf("нужен токен (команда `balancer token`)"))
			return
		}
		h(w, r)
	}
}

func (a *API) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Write(uiHTML)
	})
	mux.HandleFunc("GET /api/overview", a.auth(a.overview))
	mux.HandleFunc("GET /api/stats", a.auth(a.statsView))
	mux.HandleFunc("GET /api/traffic/network", a.auth(a.networkTraffic))
	mux.HandleFunc("GET /api/stats/history", a.auth(a.statsHistory))
	mux.HandleFunc("GET /api/logs", a.auth(a.consoleLogs))
	mux.HandleFunc("GET /api/settings", a.auth(a.getSettings))
	mux.HandleFunc("PUT /api/settings", a.auth(a.putSettings))
	mux.HandleFunc("DELETE /api/settings/{key}", a.auth(a.resetSetting))
	mux.HandleFunc("POST /api/terminal", a.auth(a.terminal))
	mux.HandleFunc("GET /api/terminal/help", a.auth(a.terminalHelp))
	mux.HandleFunc("GET /api/users", a.auth(a.users))
	mux.HandleFunc("GET /api/qr", a.auth(a.qr))
	a.registerSite(mux)
	a.registerSubs(mux)
	a.registerForum(mux)
	a.registerPages(mux)
	a.registerBackup(mux)
	mux.HandleFunc("POST /api/users", a.auth(a.addUser))
	mux.HandleFunc("POST /api/users/{name}/nick", a.auth(a.userNick))
	mux.HandleFunc("POST /api/users/{name}/channel", a.auth(a.userChannel))
	mux.HandleFunc("POST /api/users/{name}/block", a.auth(a.userBlock))
	mux.HandleFunc("POST /api/users/{name}/unblock", a.auth(a.userUnblock))
	mux.HandleFunc("POST /api/users/{name}/{op}", a.auth(a.userOp))
	mux.HandleFunc("DELETE /api/users/{name}", a.auth(a.delUser))
	mux.HandleFunc("GET /api/wg", a.auth(a.wgGet))
	mux.HandleFunc("POST /api/wg/peers", a.auth(a.wgAdd))
	mux.HandleFunc("POST /api/wg/peers/{name}/{op}", a.auth(a.wgOp))
	mux.HandleFunc("DELETE /api/wg/peers/{name}", a.auth(a.wgDelete))
	mux.HandleFunc("GET /api/wg/peers/{name}/config", a.auth(a.wgConfig))
	mux.HandleFunc("POST /api/pin", a.auth(a.pin))
	a.registerServers(mux)
	mux.HandleFunc("POST /api/refresh", a.auth(a.doRefresh))
	mux.HandleFunc("POST /api/recheck", a.auth(a.recheck))
}

func (a *API) overview(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	sw, _ := a.store.RecentSwitches(ctx, 20)
	catalogGroups,_:=a.store.catalogCategories(ctx)
	doc := map[string]any{"snapshot": a.chk.Snapshot(), "switches": sw, "ready": a.core.Ready(), "role": a.cfg.Role, "channels": a.cfg.channels(), "pool_categories": a.cfg.categoryList(), "pool_sources": a.cfg.poolSourceGroups(), "pool_routes": a.cfg.poolRoutes()}
	doc["pool_sources"]=append(a.cfg.poolSourceGroups(),catalogGroups...)
	if publicURL := a.cfg.siteBaseURL(); publicURL != "" {
		doc["public_url"] = publicURL
	}
	if gs, err := a.core.GatewayState(); err == nil {
		doc["gateway"] = gs
	} else {
		doc["gateway_error"] = err.Error()
	}
	writeJSON(w, 200, doc)
}

// settingsView returns the effective values, which of them are overridden in the database, and help texts.
func (a *API) settingsView(ctx context.Context) (map[string]any, error) {
	stored, _, err := a.store.LoadSettings(ctx)
	if err != nil {
		return nil, err
	}
	over := []string{}
	help := map[string]string{}
	for _, d := range settingDefs {
		help[d.key] = d.help
		if _, ok := stored[d.key]; ok {
			over = append(over, d.key)
		}
	}
	return map[string]any{"values": a.cfg.Effective(), "overridden": over, "help": help}, nil
}

func (a *API) getSettings(w http.ResponseWriter, r *http.Request) {
	v, err := a.settingsView(r.Context())
	if err != nil {
		apiErr(w, 500, err)
		return
	}
	writeJSON(w, 200, v)
}

func (a *API) putSettings(w http.ResponseWriter, r *http.Request) {
	var m map[string]json.RawMessage
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&m); err != nil || len(m) == 0 {
		apiErr(w, 400, fmt.Errorf("ожидается JSON {настройка: значение}"))
		return
	}
	if err := ValidateSettings(m); err != nil {
		apiErr(w, 400, err)
		return
	}
	a.cfg.settingsMu.Lock()
	defer a.cfg.settingsMu.Unlock()
	for _, setting := range []string{"site_channel", "builtin_channel"} {
		if raw, found := m[setting]; found {
			var id string
			_ = json.Unmarshal(raw, &id)
			if id != "" && id != "assigned" && !a.cfg.hasChannel(id) {
				apiErr(w, 400, fmt.Errorf("Канал не найден"))
				return
			}
		}
	}
	for k, raw := range m {
		if err := a.store.PutSetting(r.Context(), k, raw); err != nil {
			apiErr(w, 500, err)
			return
		}
	}
	if err := a.cfg.ApplySettings(m); err != nil {
		apiErr(w, 400, err)
		return
	}
	a.afterSettings(m)
	v, _ := a.settingsView(r.Context())
	writeJSON(w, 200, v)
}

func (a *API) resetSetting(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("key")
	if settingDefFor(key) == nil {
		apiErr(w, 400, fmt.Errorf("неизвестная настройка %q", key))
		return
	}
	if err := a.store.DeleteSetting(r.Context(), key); err != nil {
		apiErr(w, 500, err)
		return
	}
	writeJSON(w, 200, map[string]string{"ok": "сброшено; значение из config.yaml вернётся после перезапуска"})
}

// afterSettings triggers whatever has to happen right away after a change.
func (a *API) afterSettings(m map[string]json.RawMessage) {
	_, sub := m["subscriptions"]
	_, id := m["node_identity"]
	_, userSub := m["users_subscriptions"]
	if sub || userSub || id {
		a.kick()
	}
	if _, ok := m["blocked_exit_countries"]; ok {
		go a.chk.evaluate(false)
	}
	for key := range m {
		if key == "channels" || key == "builtin_channel" || key == "user_default_subs" || key == "pool_routes" || key == "pool_categories" || key == "node_exclusions" || strings.HasPrefix(key, "outbound_") {
			if a.chk.reconfigure != nil {
				a.chk.reconfigure()
			}
			go a.chk.evaluate(false)
			break
		}
	}
}

func (a *API) kick() {
	select {
	case a.refresh <- struct{}{}:
	default:
	}
}

type userView struct {
	ID           int64      `json:"id"`      // sequential number of the user: never changes
	Nick         string     `json:"nick"`    // shown to the person
	Channel      string     `json:"channel"` // balancer channel: admin or users
	Name         string     `json:"name"`
	Enabled      bool       `json:"enabled"`
	Gateway      string     `json:"gateway"`      // the main balancer link
	Subscription string     `json:"subscription"` // balancers + all servers
	Modes        []linkView `json:"modes"`        // the three balancers: current, best speed, best ping
	Subs         []linkView `json:"subs"`         // the two subscriptions
	Expires      int64      `json:"expires"`      // end of the subscription, unix seconds, 0 = no limit
	Account      bool       `json:"account"`      // registered on the site (managed in the "Сайт" tab)
	OwnSubs      []string   `json:"own_subs"`     // list set for this user (null = by plan or default)
	SubKeys      []string   `json:"sub_keys"`     // what he may take in the end
	SubSource    string     `json:"sub_source"`   // user | plan | default
	PlanID       int64      `json:"plan_id"`
	SubFetched   int64      `json:"sub_fetched"`
	SubFetches   int64      `json:"sub_fetches"`
	BlockKind    string     `json:"block_kind,omitempty"` // "" = not blocked: unpaid | ban | other
	BlockReason  string     `json:"block_reason,omitempty"`
	BlockedAt    int64      `json:"blocked_at,omitempty"`
	Traffic30    int64      `json:"traffic_30"`          // bytes of the last 30 days, all servers
	TrafficAll   int64      `json:"traffic_all"`         // bytes in total
	LastSeen     int64      `json:"last_seen,omitempty"` // when he was last seen on a server, unix seconds
}

// linkView is a link with its title (the panel shows a QR code for each).
type linkView struct {
	Kind  string `json:"kind"`
	Title string `json:"title"`
	Link  string `json:"link"`
}

func newUserView(cfg *Config, u User) userView { return newUserViewB(cfg, u, nil) }

// newUserViewB also names the bundles in the list of subscriptions.
func newUserViewB(cfg *Config, u User, bundles map[string]string) userView {
	v := userView{ID: u.ID, Nick: u.DisplayNick(), Name: u.Name, Enabled: u.Enabled, Channel: u.Chan(), Subscription: subURL(cfg, u.SubToken)}
	if u.Expires != nil {
		v.Expires = u.Expires.Unix()
	}
	for _, m := range userModesOf(cfg, u) {
		k := m
		if k == "" {
			k = "current"
		}
		title := "Балансировщик: " + baseTitle(modeBase(m))
		for _, ch := range cfg.channels() {
			if ch.ID == modeChannel(m) {
				title = ch.Name + " · " + baseTitle(modeBase(m))
				break
			}
		}
		v.Modes = append(v.Modes, linkView{k, title, modeLink(cfg, u, m)})
	}
	if len(v.Modes) > 0 {
		v.Gateway = v.Modes[0].Link
	}
	v.OwnSubs = u.Subs
	v.SubKeys, v.SubSource = effectiveSubs(cfg, u)
	if u.PlanID != nil {
		v.PlanID = *u.PlanID
	}
	if u.SubFetched != nil {
		v.SubFetched = u.SubFetched.Unix()
	}
	v.SubFetches = u.SubFetches
	v.BlockKind, v.BlockReason = u.BlockKind, u.BlockReason
	if u.BlockedAt != nil {
		v.BlockedAt = u.BlockedAt.Unix()
	}
	v.Subs = []linkView{}
	if v.Subscription != "" {
		for _, k := range v.SubKeys {
			v.Subs = append(v.Subs, linkView{k, subTitle(k, bundles), subURLKind(cfg, u.SubToken, k)})
		}
	}
	return v
}

// qr draws a QR code (PNG) of the given text. The panel asks for the links of the user, so it needs the token like everything else.
func (a *API) qr(w http.ResponseWriter, r *http.Request) {
	d := r.URL.Query().Get("d")
	if d == "" || len(d) > 1800 {
		apiErr(w, 400, fmt.Errorf("нужен текст до 1800 символов"))
		return
	}
	png, err := qrcode.Encode(d, qrcode.Medium, 320)
	if err != nil {
		apiErr(w, 500, err)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(png)
}

func (a *API) users(w http.ResponseWriter, r *http.Request) {
	us, err := a.store.ListUsers(r.Context())
	if err != nil {
		apiErr(w, 500, err)
		return
	}
	out := []userView{}
	names := a.bundleNames(r)
	index, err := a.store.LoadSubIndex(r.Context(), a.cfg)
	if err != nil {
		apiErr(w, 500, err)
		return
	}
	sums, _ := a.store.TrafficSummary(r.Context())
	for _, u := range us {
		u.GatewayChannels, _ = index.grants(a.cfg, u)
		u.NoBalancer = len(u.GatewayChannels) == 0
		v := newUserViewB(a.cfg, u, names)
		if t := sums[u.Name]; t != nil {
			v.Traffic30, v.TrafficAll = t.D30Up+t.D30Down, t.AllUp+t.AllDown
			if !t.LastSeen.IsZero() {
				v.LastSeen = t.LastSeen.Unix()
			}
		}
		out = append(out, v)
	}
	writeJSON(w, 200, out)
}

func (a *API) addUser(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil || strings.TrimSpace(in.Name) == "" || len(in.Name) > 64 {
		apiErr(w, 400, fmt.Errorf("нужно имя пользователя (до 64 символов)"))
		return
	}
	if strings.ContainsAny(in.Name, "~") {
		apiErr(w, 400, fmt.Errorf("в имени нельзя символ ~ (он нужен для режимов балансировщика)"))
		return
	}
	if _, err := a.store.AddUser(r.Context(), strings.TrimSpace(in.Name)); err != nil {
		apiErr(w, 409, fmt.Errorf("не удалось создать (имя занято?): %v", err))
		return
	}
	if d := a.cfg.defaultDays(); d > 0 { // user_default_days
		if uid, err := a.store.UserIDByName(r.Context(), strings.TrimSpace(in.Name)); err == nil {
			_ = a.store.SetUserExpiry(r.Context(), uid, ptrTime(time.Now().Add(time.Duration(d)*24*time.Hour)))
		}
	}
	a.users(w, r)
}

func (a *API) userOp(w http.ResponseWriter, r *http.Request) {
	name, op := r.PathValue("name"), r.PathValue("op")
	if op != "enable" && op != "disable" {
		apiErr(w, 400, fmt.Errorf("операция enable или disable"))
		return
	}
	if err := a.store.SetUserEnabled(r.Context(), name, op == "enable"); err != nil {
		apiErr(w, 404, err)
		return
	}
	a.users(w, r)
}

// userNick changes the nick of a user: {"nick":"..."}.
func (a *API) userNick(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Nick string `json:"nick"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&in); err != nil {
		apiErr(w, 400, fmt.Errorf("ожидается JSON {nick}"))
		return
	}
	if err := a.store.SetNick(r.Context(), r.PathValue("name"), in.Nick); err != nil {
		apiErr(w, 400, err)
		return
	}
	a.users(w, r)
}

// userChannel moves a user to a channel of the balancer: {"channel":"admin|users"}. His links change (the keys of the
// other channel's modes), the gateway takes the new list over with the next reconcile.
func (a *API) userChannel(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Channel string `json:"channel"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&in); err != nil {
		apiErr(w, 400, fmt.Errorf("ожидается JSON {channel: admin|users}"))
		return
	}
	if !a.cfg.hasChannel(in.Channel) {
		apiErr(w, 400, fmt.Errorf("Канал не найден"))
		return
	}
	if err := a.store.SetChannel(r.Context(), r.PathValue("name"), in.Channel); err != nil {
		apiErr(w, 400, err)
		return
	}
	a.kick()
	a.users(w, r)
}

// userBlock blocks a user: {"kind":"unpaid|ban|other","reason":"..."}.
func (a *API) userBlock(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Kind   string `json:"kind"`
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil {
		apiErr(w, 400, fmt.Errorf("ожидается JSON {kind: unpaid|ban|other, reason}"))
		return
	}
	if err := a.store.BlockUser(r.Context(), r.PathValue("name"), in.Kind, in.Reason); err != nil {
		apiErr(w, 400, err)
		return
	}
	a.users(w, r)
}

func (a *API) userUnblock(w http.ResponseWriter, r *http.Request) {
	if err := a.store.UnblockUser(r.Context(), r.PathValue("name")); err != nil {
		apiErr(w, 404, err)
		return
	}
	a.users(w, r)
}

// delUser removes a user for good: the link stops working and the history of the user is dropped.
func (a *API) delUser(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	ok, err := a.store.DeleteUser(r.Context(), name)
	if err != nil {
		apiErr(w, 500, err)
		return
	}
	if !ok {
		apiErr(w, 404, fmt.Errorf("пользователь %q не найден", name))
		return
	}
	a.users(w, r)
}

func (a *API) pin(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Node   string `json:"node"`
		Mode   string `json:"mode"`
		Policy string `json:"policy"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil {
		apiErr(w, 400, fmt.Errorf("ожидается JSON {node, mode, policy}"))
		return
	}
	key := outboundKey(in.Mode)
	if !slices.Contains(a.cfg.modes(), in.Mode) {
		apiErr(w, 400, fmt.Errorf("неизвестный балансировщик %q", in.Mode))
		return
	}
	if a.cfg.Role == "panel" {
		apiErr(w, 409, fmt.Errorf("выходные узлы настраиваются на контроллере балансировщика"))
		return
	}
	msg := "включён автоматический выбор"
	binding := outboundBinding{}
	if strings.TrimSpace(in.Node) != "" {
		if in.Policy == "" {
			in.Policy = policyPin // compatibility with switch and the old panel
		}
		if in.Policy != policyPin && in.Policy != policyManual {
			apiErr(w, 400, fmt.Errorf("доступны policy: pin или manual"))
			return
		}
		n, err := a.chk.bindingNode(in.Mode, in.Node, in.Policy)
		if err != nil {
			apiErr(w, 400, err)
			return
		}
		binding = outboundBinding{Node: n.ID, Policy: in.Policy}
		msg = "сохранён выбор узла «" + n.Name + "»"
	}
	raw, _ := json.Marshal(binding)
	a.cfg.settingsMu.Lock()
	defer a.cfg.settingsMu.Unlock()
	if id, _, ok := customMode(in.Mode); ok {
		channels := a.cfg.channels()
		index := slices.IndexFunc(channels, func(ch Channel) bool { return ch.ID == id })
		if index < 0 {
			apiErr(w, 404, fmt.Errorf("Канал не найден"))
			return
		}
		bindings := maps.Clone(channels[index].Bindings)
		if bindings == nil {
			bindings = map[string]outboundBinding{}
		}
		if binding.Node == "" {
			delete(bindings, in.Mode)
		} else {
			bindings[in.Mode] = binding
		}
		channels[index].Bindings = bindings
		key = "channels"
		raw, _ = json.Marshal(channels)
	}
	if err := a.store.PutSetting(r.Context(), key, raw); err != nil {
		apiErr(w, 500, err)
		return
	}
	m := map[string]json.RawMessage{key: raw}
	if err := a.cfg.ApplySettings(m); err != nil {
		apiErr(w, 400, err)
		return
	}
	a.afterSettings(m)
	writeJSON(w, 200, map[string]string{"ok": msg})
}

func (a *API) doRefresh(w http.ResponseWriter, r *http.Request) {
	a.kick()
	writeJSON(w, 200, map[string]string{"ok": "подписки будут скачаны сейчас"})
}

func (a *API) recheck(w http.ResponseWriter, r *http.Request) {
	a.chk.ForceGeo(r.Context())
	writeJSON(w, 200, map[string]string{"ok": "страна выхода будет измерена заново для всех узлов"})
}

// WatchSettings applies the stored settings now and then keeps applying changes made through the
// command line (they only touch the database).
func WatchSettings(ctx context.Context, cfg *Config, st *Store, onChange func(map[string]json.RawMessage)) {
	last := ""
	apply := func() {
		cfg.settingsMu.Lock()
		defer cfg.settingsMu.Unlock()
		m, stamp, err := st.LoadSettings(ctx)
		if err != nil || stamp == last {
			return
		}
		first := last == ""
		last = stamp
		good := map[string]json.RawMessage{}
		for k, raw := range m {
			if err := ValidateSettings(map[string]json.RawMessage{k: raw}); err != nil {
				log.Printf("settings: %s skipped: %v", k, err)
				continue
			}
			good[k] = raw
		}
		if len(good) == 0 {
			return
		}
		if err := cfg.ApplySettings(good); err != nil {
			log.Printf("settings: %v", err)
			return
		}
		keys := make([]string, 0, len(good))
		for k := range good {
			keys = append(keys, k)
		}
		log.Printf("settings: applied from database: %s", strings.Join(keys, ", "))
		if !first && onChange != nil {
			onChange(good)
		}
	}
	apply() // the first application is synchronous: the config must be right before sing-box starts
	go func() {
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				apply()
			}
		}
	}()
}

func (a *API) statsView(w http.ResponseWriter, r *http.Request) {
	if a.stats == nil {
		apiErr(w, 503, fmt.Errorf("statistics are not running"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	v, err := a.stats.View(ctx)
	if err != nil {
		apiErr(w, 500, err)
		return
	}
	writeJSON(w, 200, v)
}

func (a *API) statsHistory(w http.ResponseWriter, r *http.Request) {
	if a.stats == nil {
		apiErr(w, 503, fmt.Errorf("statistics are not running"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	pts, err := a.stats.History(ctx, r.URL.Query().Get("range"))
	if err != nil {
		apiErr(w, 500, err)
		return
	}
	if pts == nil {
		pts = []SysSample{}
	}
	writeJSON(w, 200, map[string]any{"points": pts})
}

// consoleLogs serves the console: src=controller (this process) or src=gateway.
func (a *API) consoleLogs(w http.ResponseWriter, r *http.Request) {
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	switch r.URL.Query().Get("src") {
	case "user":
		name := r.URL.Query().Get("user")
		if name == "" {
			apiErr(w, 400, fmt.Errorf("укажите user"))
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		pg, err := a.core.GatewayUserLogs(ctx, name, after, limit)
		if err != nil {
			apiErr(w, 502, err)
			return
		}
		writeJSON(w, 200, pg)
	case "gateway":
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		pg, err := a.core.GatewayLogs(ctx, after, limit)
		if err != nil {
			apiErr(w, 502, err)
			return
		}
		writeJSON(w, 200, pg)
	default:
		if a.logs == nil {
			apiErr(w, 503, fmt.Errorf("console is not running"))
			return
		}
		writeJSON(w, 200, a.logs.Since(after, limit))
	}
}

// networkTraffic is the traffic of the whole network: every server separately and the sum.
func (a *API) networkTraffic(w http.ResponseWriter, r *http.Request) {
	list, err := a.store.TrafficByServer(r.Context(), "")
	if err != nil {
		apiErr(w, 500, err)
		return
	}
	var t ServerUsage
	for _, s := range list {
		t.Up, t.Down, t.D30Up, t.D30Dn = t.Up+s.Up, t.Down+s.Down, t.D30Up+s.D30Up, t.D30Dn+s.D30Dn
	}
	writeJSON(w, 200, map[string]any{"servers": list, "total": t})
}
