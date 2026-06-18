package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	gin "github.com/gin-gonic/gin"
	proxyconfig "github.com/router-for-me/CLIProxyAPI/v7/internal/config"
	internallogging "github.com/router-for-me/CLIProxyAPI/v7/internal/logging"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/pluginhost"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/redisqueue"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/registry"
	sdkaccess "github.com/router-for-me/CLIProxyAPI/v7/sdk/access"
	"github.com/router-for-me/CLIProxyAPI/v7/sdk/cliproxy/auth"
	sdkconfig "github.com/router-for-me/CLIProxyAPI/v7/sdk/config"
)

func newTestServer(t *testing.T) *Server {
	t.Helper()
	return newTestServerWithOptions(t)
}

func newTestServerWithOptions(t *testing.T, opts ...ServerOption) *Server {
	t.Helper()

	gin.SetMode(gin.TestMode)

	tmpDir := t.TempDir()
	authDir := filepath.Join(tmpDir, "auth")
	if err := os.MkdirAll(authDir, 0o700); err != nil {
		t.Fatalf("failed to create auth dir: %v", err)
	}

	cfg := &proxyconfig.Config{
		SDKConfig: sdkconfig.SDKConfig{
			APIKeys: []string{"test-key"},
		},
		Port:                   0,
		AuthDir:                authDir,
		Debug:                  true,
		LoggingToFile:          false,
		UsageStatisticsEnabled: false,
	}

	authManager := auth.NewManager(nil, nil, nil)
	accessManager := sdkaccess.NewManager()

	configPath := filepath.Join(tmpDir, "config.yaml")
	return NewServer(cfg, authManager, accessManager, configPath, opts...)
}

func TestHealthz(t *testing.T) {
	server := newTestServer(t)

	t.Run("GET", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		rr := httptest.NewRecorder()
		server.engine.ServeHTTP(rr, req)

		if rr.Code != http.StatusOK {
			t.Fatalf("unexpected status code: got %d want %d; body=%s", rr.Code, http.StatusOK, rr.Body.String())
		}

		var resp struct {
			Status string `json:"status"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
			t.Fatalf("failed to parse response JSON: %v; body=%s", err, rr.Body.String())
		}
		if resp.Status != "ok" {
			t.Fatalf("unexpected response status: got %q want %q", resp.Status, "ok")
		}
	})

	t.Run("HEAD", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodHead, "/healthz", nil)
		rr := httptest.NewRecorder()
		server.engine.ServeHTTP(rr, req)

		if rr.Code != http.StatusOK {
			t.Fatalf("unexpected status code: got %d want %d; body=%s", rr.Code, http.StatusOK, rr.Body.String())
		}
		if rr.Body.Len() != 0 {
			t.Fatalf("expected empty body for HEAD request, got %q", rr.Body.String())
		}
	})
}

func TestNewServerWithPluginHostInjectsHandlerInterceptors(t *testing.T) {
	host := pluginhost.New()
	server := newTestServerWithOptions(t, WithPluginHost(host))

	if server.handlers == nil {
		t.Fatal("server handlers = nil")
	}
	got, ok := server.handlers.PluginHost.(*pluginhost.Host)
	if !ok || got != host {
		t.Fatalf("handler plugin host = %#v, want configured host", server.handlers.PluginHost)
	}
}

func TestNewServerWithoutPluginHostLeavesHandlerInterceptorsDisabled(t *testing.T) {
	server := newTestServer(t)

	if server.handlers == nil {
		t.Fatal("server handlers = nil")
	}
	if server.handlers.PluginHost != nil {
		t.Fatalf("handler plugin host = %#v, want nil", server.handlers.PluginHost)
	}
}

func TestManagementUsageRequiresManagementAuthAndPopsArray(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "test-management-key")

	prevQueueEnabled := redisqueue.Enabled()
	redisqueue.SetEnabled(false)
	t.Cleanup(func() {
		redisqueue.SetEnabled(false)
		redisqueue.SetEnabled(prevQueueEnabled)
	})

	server := newTestServer(t)

	redisqueue.Enqueue([]byte(`{"id":1}`))
	redisqueue.Enqueue([]byte(`{"id":2}`))

	missingKeyReq := httptest.NewRequest(http.MethodGet, "/v0/management/usage-queue?count=2", nil)
	missingKeyRR := httptest.NewRecorder()
	server.engine.ServeHTTP(missingKeyRR, missingKeyReq)
	if missingKeyRR.Code != http.StatusUnauthorized {
		t.Fatalf("missing key status = %d, want %d body=%s", missingKeyRR.Code, http.StatusUnauthorized, missingKeyRR.Body.String())
	}

	legacyReq := httptest.NewRequest(http.MethodGet, "/v0/management/usage?count=2", nil)
	legacyReq.Header.Set("Authorization", "Bearer test-management-key")
	legacyRR := httptest.NewRecorder()
	server.engine.ServeHTTP(legacyRR, legacyReq)
	if legacyRR.Code != http.StatusNotFound {
		t.Fatalf("legacy usage status = %d, want %d body=%s", legacyRR.Code, http.StatusNotFound, legacyRR.Body.String())
	}

	authReq := httptest.NewRequest(http.MethodGet, "/v0/management/usage-queue?count=2", nil)
	authReq.Header.Set("Authorization", "Bearer test-management-key")
	authRR := httptest.NewRecorder()
	server.engine.ServeHTTP(authRR, authReq)
	if authRR.Code != http.StatusOK {
		t.Fatalf("authenticated status = %d, want %d body=%s", authRR.Code, http.StatusOK, authRR.Body.String())
	}

	var payload []json.RawMessage
	if errUnmarshal := json.Unmarshal(authRR.Body.Bytes(), &payload); errUnmarshal != nil {
		t.Fatalf("unmarshal response: %v body=%s", errUnmarshal, authRR.Body.String())
	}
	if len(payload) != 2 {
		t.Fatalf("response records = %d, want 2", len(payload))
	}
	for i, raw := range payload {
		var record struct {
			ID int `json:"id"`
		}
		if errUnmarshal := json.Unmarshal(raw, &record); errUnmarshal != nil {
			t.Fatalf("unmarshal record %d: %v", i, errUnmarshal)
		}
		if record.ID != i+1 {
			t.Fatalf("record %d id = %d, want %d", i, record.ID, i+1)
		}
	}

	if remaining := redisqueue.PopOldest(1); len(remaining) != 0 {
		t.Fatalf("remaining queue = %q, want empty", remaining)
	}
}

func TestManagementPluginsRouteRegistered(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "test-management-key")

	server := newTestServer(t)

	req := httptest.NewRequest(http.MethodGet, "/v0/management/plugins", nil)
	req.Header.Set("Authorization", "Bearer test-management-key")
	rr := httptest.NewRecorder()
	server.engine.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d body=%s", rr.Code, http.StatusOK, rr.Body.String())
	}

	var payload struct {
		PluginsEnabled bool  `json:"plugins_enabled"`
		Plugins        []any `json:"plugins"`
	}
	if errUnmarshal := json.Unmarshal(rr.Body.Bytes(), &payload); errUnmarshal != nil {
		t.Fatalf("unmarshal response: %v body=%s", errUnmarshal, rr.Body.String())
	}
	if payload.Plugins == nil {
		t.Fatalf("plugins field = nil, want array; body=%s", rr.Body.String())
	}
}

func TestHomeEnabledHidesManagementEndpointsAndControlPanel(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "test-management-key")

	server := newTestServer(t)
	server.cfg.Home.Enabled = true

	t.Run("management endpoints return 404", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/v0/management/config", nil)
		req.Header.Set("Authorization", "Bearer test-management-key")
		rr := httptest.NewRecorder()
		server.engine.ServeHTTP(rr, req)
		if rr.Code != http.StatusNotFound {
			t.Fatalf("status = %d, want %d body=%s", rr.Code, http.StatusNotFound, rr.Body.String())
		}
	})

	t.Run("management control panel returns 404", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/management.html", nil)
		rr := httptest.NewRecorder()
		server.engine.ServeHTTP(rr, req)
		if rr.Code != http.StatusNotFound {
			t.Fatalf("status = %d, want %d body=%s", rr.Code, http.StatusNotFound, rr.Body.String())
		}
	})
}

func TestManagementControlPanelDisablesBrowserCache(t *testing.T) {
	t.Setenv("MANAGEMENT_PASSWORD", "test-management-key")

	tmpDir := t.TempDir()
	managementFile := filepath.Join(tmpDir, "management.html")
	if err := os.WriteFile(managementFile, []byte("<html><body>ok</body></html>"), 0o600); err != nil {
		t.Fatalf("write management asset: %v", err)
	}
	t.Setenv("MANAGEMENT_STATIC_PATH", managementFile)

	server := newTestServer(t)

	req := httptest.NewRequest(http.MethodGet, "/management.html", nil)
	rr := httptest.NewRecorder()
	server.engine.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d body=%s", rr.Code, http.StatusOK, rr.Body.String())
	}
	if got := rr.Header().Get("Cache-Control"); !strings.Contains(got, "no-store") {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	if got := rr.Header().Get("Pragma"); got != "no-cache" {
		t.Fatalf("Pragma = %q, want no-cache", got)
	}
	if got := rr.Header().Get("Expires"); got != "0" {
		t.Fatalf("Expires = %q, want 0", got)
	}
}

func TestPatchManagementControlPanelHTMLAuthFilesPageSizeLimit(t *testing.T) {
	input := []byte(strings.Join([]string{
		"Hy=e=>Math.min(30,Math.max(3,Math.round(e)))",
		"i<3||i>30||(ot(i),v(1))",
		"className:W.pageSizeSelect,type:`number`,min:3,max:30,step:1",
	}, "\n"))

	got := string(patchManagementControlPanelHTML(input))

	for _, want := range []string{
		"Hy=e=>Math.min(500,Math.max(3,Math.round(e)))",
		"i<3||i>500||(ot(i),v(1))",
		"className:W.pageSizeSelect,type:`number`,min:3,max:500,step:1",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("patched HTML missing %q in %q", want, got)
		}
	}
	for _, old := range []string{
		"Math.min(30,",
		"i>30",
		"max:30",
	} {
		if strings.Contains(got, old) {
			t.Fatalf("patched HTML still contains %q in %q", old, got)
		}
	}
}

func TestPatchManagementControlPanelHTMLAuthFilesHealthyFilter(t *testing.T) {
	input := []byte(strings.Join([]string{
		"Ky=e=>{let t=e.status_message??e.statusMessage;return typeof t==`string`?t.trim():t==null?``:String(t).trim()},qy=e=>Ky(e).length>0,Jy=",
		"[d,f]=(0,y.useState)(!1),[p,m]=(0,y.useState)(!1)",
		"batchDelete:Te}=zS(),Ee=rC(F),{excluded:De,",
		"ft=(0,y.useMemo)(()=>F.filter(e=>!(l&&!qy(e)||d&&e.disabled!==!0)),[d,F,l]),pt=",
		"mt=(0,y.useMemo)(()=>{let e={all:ft.length};return ft.forEach(t=>{let n=Wy(String(t.type??t.provider??``));n&&(e[n]=(e[n]||0)+1)}),e},[ft])",
		"vt=(0,y.useMemo)(()=>{let e=[..._t];return D===`default`?e.sort((e,t)=>{let n=Wy(String(e.provider??e.type??`unknown`)),r=Wy(String(t.provider??t.type??`unknown`)),i=n.localeCompare(r);return i===0?e.name.localeCompare(t.name):i}):D===`az`?e.sort((e,t)=>e.name.localeCompare(t.name)):D===`priority`&&e.sort((e,t)=>{let n=Zy(e.priority??e.priority)??0;return(Zy(t.priority??t.priority)??0)-n}),e},[_t,D])",
		"Mt=(0,I.jsxs)(`div`,{className:W.titleWrapper,children:[(0,I.jsx)(`span`,{children:e(`auth_files.title_section`)}),F.length>0&&(0,I.jsx)(`span`,{className:W.countBadge,children:F.length})]}),Nt=",
		"checked:d,onChange:e=>{f(e),v(1)},ariaLabel:e(`auth_files.disabled_filter_only`),label:(0,I.jsx)(`span`,{className:W.filterToggleLabel,children:e(`auth_files.disabled_filter_only`)})})}),(0,I.jsx)(`div`,{className:W.filterToggleCard,children:(0,I.jsx)(P_,{checked:p,onChange:e=>m(e),ariaLabel:e(`auth_files.compact_mode_label`)",
		"At=(0,y.useCallback)(e=>{let t=(e||(s===`all`?``:String(s))).trim(),n=new URLSearchParams;t&&n.set(`provider`,t);let r=n.toString();o(`/auth-files/oauth-model-alias${r?`?${r}`:``}`,{state:{fromAuthFiles:!0}})},[s,o]);(0,y.useLayoutEffect)",
		"children:[(0,I.jsx)(L,{variant:`secondary`,size:`sm`,onClick:ut,disabled:ie,children:e(`common.refresh`)}),(0,I.jsx)(L,{size:`sm`,onClick:pe,disabled:nt||oe,loading:oe,children:e(`auth_files.upload_button`)})",
		"function SS(e){let{t}=Yo(),{file:n,compact:r,selected:i,resolvedTheme:a,disableControls:o,deleting:s,statusUpdating:c,quotaFilterType:l,statusBarCache:u,onShowModels:d,onDownload:f,onOpenPrefixProxyEditor:p,onDelete:m,onToggleStatus:h,onToggleSelect:g}=e,",
		"T=l&&xS(n)===l?l:null,E=!!T&&!y&&!r,D=T===`antigravity`?W.antigravityCard:T===`claude`?W.claudeCard:T===`codex`?W.codexCard:T===`gemini-cli`?W.geminiCliCard:T===`kimi`?W.kimiCard:T===`xai`?W.xaiCard:``",
		"A=Ky(n),j=!!A&&!bS.has(A.toLowerCase()),ee=Zy(n.priority??n.priority),M=typeof n.note==`string`?n.note.trim():``,N=y?t(`auth_files.type_virtual`)||`虚拟认证文件`:n.disabled?t(`auth_files.health_status_disabled`):t(j?`auth_files.health_status_warning`:A?`auth_files.health_status_healthy`:`auth_files.status_toggle_label`),te=y?W.stateBadgeVirtual:n.disabled?W.stateBadgeDisabled:j?W.stateBadgeWarning:W.stateBadgeActive;return",
		"E&&T&&(0,I.jsx)(yS,{file:n,quotaType:T,disableControls:o})",
		"children:St.map(e=>(0,I.jsx)(SS,{file:e,compact:p,selected:ne.has(e.name),resolvedTheme:r,disableControls:nt,deleting:se,statusUpdating:le,quotaFilterType:it,statusBarCache:Ee,onShowModels:qe,onDownload:_e,onOpenPrefixProxyEditor:Qe,onDelete:he,onToggleStatus:ve,onToggleSelect:ye},e.name))}",
		"let{filter:o,problemOnly:s,disabledOnly:c,onResetFilterToAll:l,onResetProblemOnly:u,onResetDisabledOnly:d}=a,f=o!==`all`,p=s===!0,h=c===!0,g=",
		";h?_=e(`auth_files.delete_filtered_result_confirm`):p?",
		"if(!f&&!p&&!h)await Zh.deleteAll()",
		"let n=r.filter(e=>!(tb(e)||f&&Wy(String(e.type??e.provider??``))!==o||p&&!qy(e)||h&&e.disabled!==!0));",
		"h?n=e(`auth_files.delete_filtered_result_none`):p&&",
		"s===0&&h?t(e(`auth_files.delete_filtered_result_success`,{count:a}),`success`):",
		"t(h?e(`auth_files.delete_filtered_result_partial`,{success:a,failed:s}):p?",
		"f&&l(),p&&u(),h&&d()",
		"onClick:()=>ge({filter:s,problemOnly:l,disabledOnly:d,onResetFilterToAll:()=>c(`all`),onResetProblemOnly:()=>u(!1),onResetDisabledOnly:()=>f(!1)})",
		"Nt=d?e(`auth_files.delete_filtered_result_button`):l?",
	}, "\n"))

	got := string(patchManagementControlPanelHTML(input))
	for _, want := range []string{
		"cpaHealthyAuth=e=>",
		"cpaStrictHealthyAuth=(e,t)=>",
		"cpaQuotaHasCapacity=e=>",
		"cpaQuotaKnownBlocked=e=>",
		"cpaQuotaSetterForType=(e,t)=>",
		"cpaRefreshQuotaAccount=async(e,t,n)=>",
		"[healthyOnly,setHealthyOnly]=(0,y.useState)(!1)",
		"[availableOnly,setAvailableOnly]=(0,y.useState)(!1)",
		"[quotaRefreshing,setQuotaRefreshing]=(0,y.useState)(!1)",
		"cpaAntigravityQuota=pp(e=>e.antigravityQuota)",
		"quotaState=(0,y.useMemo)(()=>({antigravity:cpaAntigravityQuota",
		"setAntigravityQuota=pp(e=>e.setAntigravityQuota)",
		"quotaActions=(0,y.useMemo)(()=>({setAntigravityQuota:setAntigravityQuota",
		"healthyOnly&&!cpaHealthyAuth(e)",
		"availableOnly&&!cpaStrictHealthyAuth(e,quotaState)",
		"let e={all:0},t=F.filter",
		"e.all=t.length",
		"[F,l,d,healthyOnly,availableOnly,quotaState]",
		"D===`az`?e.sort((e,t)=>e.name.localeCompare(t.name))",
		"Zy(e.order)",
		"vt.length>0&&(0,I.jsx)(`span`,{className:W.countBadge,children:vt.length})",
		"auth_files.healthy_filter_only",
		"auth_files.available_filter_only",
		"refreshAllQuota=(0,y.useCallback)(async()=>",
		"Promise.allSettled(n.slice(a,a+6).map",
		"auth_files.quota_refresh_all",
		"onClick:refreshAllQuota",
		"quotaState:quotaState,statusBarCache:u",
		"cpaCardQuotaType=xS(n)",
		"E=!!cpaCardQuotaType&&!y&&!r",
		"quotaBlocked=cpaQuotaKnownBlocked(cpaQuotaForAuth(n,quotaState))",
		"authUnavailable=n.unavailable===!0||n.limited===!0||n.healthy===!1",
		"authUnavailable?t(`auth_files.health_status_warning`)",
		"E&&cpaCardQuotaType&&(0,I.jsx)(yS,{file:n,quotaType:cpaCardQuotaType,disableControls:o})",
		"quotaFilterType:it,quotaState:quotaState,statusBarCache:Ee",
		"defaultValue:`\u5237\u65b0\u5168\u90e8\u989d\u5ea6`",
		"defaultValue:`\u4ec5\u663e\u793a\u6b63\u5e38\u8d26\u53f7`",
		"defaultValue:`\u4ec5\u663e\u793a\u6b63\u5e38\u672a\u9650\u6d41`",
		"healthyResultOnly=healthyOnly===!0",
		"availableResultOnly=availableOnly===!0",
		"!f&&!p&&!h&&!healthyResultOnly&&!availableResultOnly",
		"healthyResultOnly&&!cpaHealthyAuth(e)",
		"availableResultOnly&&!cpaStrictHealthyAuth(e,quotaState)",
		"healthyResultOnly&&resetHealthyOnly()",
		"availableResultOnly&&resetAvailableOnly()",
		"healthyOnly:healthyOnly,availableOnly:availableOnly,quotaState:quotaState,onResetFilterToAll",
		"Nt=d||healthyOnly||availableOnly?",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("patched HTML missing %q in %q", want, got)
		}
	}
	for _, old := range []string{
		"[d,f]=(0,y.useState)(!1),[p,m]=(0,y.useState)(!1)",
		"typeof t.healthyOnly==`boolean`&&setHealthyOnly(t.healthyOnly)",
		"typeof t.availableOnly==`boolean`&&setAvailableOnly(t.availableOnly)",
		"dC({filter:s,problemOnly:l,disabledOnly:d,healthyOnly:healthyOnly,availableOnly:availableOnly",
		"ft=(0,y.useMemo)(()=>F.filter(e=>!(l&&!qy(e)||d&&e.disabled!==!0)),[d,F,l]),pt=",
		"all:ft.length",
		"children:F.length",
		"D===`default`?e.sort",
		"disabledOnly:d,compactMode:p",
		"batchDelete:Te}=zS(),Ee=rC(F),{excluded:De,",
		"quotaState=pp(e=>({",
		"quotaActions=pp(e=>({",
		"onClick:ut,disabled:ie,children:e(`common.refresh`)}),(0,I.jsx)(L,{size:`sm`,onClick:pe",
		"T=l&&xS(n)===l?l:null,E=!!T&&!y&&!r",
		"E&&T&&(0,I.jsx)(yS,{file:n,quotaType:T,disableControls:o})",
	} {
		if strings.Contains(got, old) {
			t.Fatalf("patched HTML still contains %q in %q", old, got)
		}
	}
}

func TestPatchManagementControlPanelHTMLCurrentStaticAsset(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "static", "management.html"))
	if err != nil {
		t.Fatalf("read static management asset: %v", err)
	}
	got := patchManagementControlPanelHTML(data)

	if managementControlPanelPatchHasDanglingAuthFilesSymbols(got) {
		t.Fatal("patched static management asset contains dangling auth-files symbols")
	}
	gotString := string(got)
	for _, want := range []string{
		"cpaHealthyAuth=e=>",
		"cpaQuotaConfigForType=e=>",
		"refreshAllQuota=(0,y.useCallback)(async()=>",
		"auth_files.quota_refresh_all",
		"auth_files.healthy_filter_only",
		"auth_files.available_filter_only",
		"quotaState:quotaState,statusBarCache",
		"cpaCardQuotaType=dC(n)",
	} {
		if !strings.Contains(gotString, want) {
			t.Fatalf("patched static management asset missing %q", want)
		}
	}
}

func TestPatchManagementControlPanelHTMLSkipsIncompleteAuthFilesPatch(t *testing.T) {
	input := []byte(strings.Join([]string{
		"[d,f]=(0,y.useState)(!1),[p,m]=(0,y.useState)(!1)",
		"At=(0,y.useCallback)(e=>{let t=(e||(s===`all`?``:String(s))).trim(),n=new URLSearchParams;t&&n.set(`provider`,t);let r=n.toString();o(`/auth-files/oauth-model-alias${r?`?${r}`:``}`,{state:{fromAuthFiles:!0}})},[s,o]);px(M,`--auth-files-action-bar-height`,k)",
		"children:[(0,I.jsx)(L,{variant:`secondary`,size:`sm`,onClick:ut,disabled:ie,children:e(`common.refresh`)}),(0,I.jsx)(L,{size:`sm`,onClick:pe,disabled:nt||oe,loading:oe,children:e(`auth_files.upload_button`)})",
	}, "\n"))

	got := string(patchManagementControlPanelHTML(input))
	if got != string(input) {
		t.Fatalf("incomplete auth-files patch should return original HTML\nwant: %s\n got: %s", input, got)
	}
	if strings.Contains(got, "refreshAllQuota") || strings.Contains(got, "quotaRefreshing") {
		t.Fatalf("incomplete auth-files patch left dangling symbols in %q", got)
	}
}

func TestPatchManagementControlPanelHTMLAuthFilesBatchDownload(t *testing.T) {
	input := []byte("batchDownload:(0,y.useCallback)(async n=>{let r=Array.from(new Set(n));if(r.length===0)return;let i=0,a=0;for(let e of r)try{let t=await B.getRaw(`/auth-files/download?name=${encodeURIComponent(e)}`,{responseType:`blob`});RS({filename:e,blob:new Blob([t.data])}),i++}catch{a++}a===0?t(e(`auth_files.batch_download_success`,{count:i}),`success`):t(e(`auth_files.batch_download_partial`,{success:i,failed:a}),`warning`)},[t,e])")

	got := string(patchManagementControlPanelHTML(input))
	for _, want := range []string{
		"B.requestRaw({method:`POST`,url:`/auth-files/download-batch`",
		"data:{names:r}",
		"type:`application/zip`",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("patched HTML missing %q in %q", want, got)
		}
	}
	for _, old := range []string{
		"/auth-files/download?name=",
		"for(let e of r)",
		"batch_download_partial",
	} {
		if strings.Contains(got, old) {
			t.Fatalf("patched HTML still contains %q in %q", old, got)
		}
	}
}

func TestPatchManagementControlPanelHTMLCodexQuotaRemainingLabels(t *testing.T) {
	input := []byte(strings.Join([]string{
		"primary_window:`5 小时限额`,secondary_window:`周限额`,code_review_primary_window:`代码审查 5 小时限额`,code_review_secondary_window:`代码审查周限额`,additional_primary_window:`{{name}} 5 小时限额`,additional_secondary_window:`{{name}} 周限额`",
		"primary_window:`5-hour limit`,secondary_window:`Weekly limit`,code_review_primary_window:`Code review 5-hour limit`,code_review_secondary_window:`Code review weekly limit`,additional_primary_window:`{{name}} 5-hour limit`,additional_secondary_window:`{{name}} weekly limit`",
	}, "\n"))

	got := string(patchManagementControlPanelHTML(input))
	for _, want := range []string{
		"primary_window:`5 小时剩余`",
		"secondary_window:`周剩余`",
		"unavailable_due_zero_window:`当前不可用：{{window}} 已为 0%`",
		"window_blocked:`受限`",
		"code_review_primary_window:`代码审查 5 小时剩余`",
		"code_review_secondary_window:`代码审查周剩余`",
		"additional_primary_window:`{{name}} 5 小时剩余`",
		"additional_secondary_window:`{{name}} 周剩余`",
		"primary_window:`5-hour remaining`",
		"secondary_window:`Weekly remaining`",
		"unavailable_due_zero_window:`Unavailable: {{window}} is 0%`",
		"window_blocked:`Blocked`",
		"code_review_primary_window:`Code review 5-hour remaining`",
		"code_review_secondary_window:`Code review weekly remaining`",
		"additional_primary_window:`{{name}} 5-hour remaining`",
		"additional_secondary_window:`{{name}} weekly remaining`",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("patched HTML missing %q in %q", want, got)
		}
	}
	for _, old := range []string{
		"5 小时限额",
		"周限额",
		"5-hour limit",
		"Weekly limit",
	} {
		if strings.Contains(got, old) {
			t.Fatalf("patched HTML still contains %q in %q", old, got)
		}
	}
}

func TestPatchManagementControlPanelHTMLCodexQuotaUnavailableWhenAnyWindowIsZero(t *testing.T) {
	input := []byte("return s.length===0?(d.push(a(`div`,{key:`empty`,className:r.quotaMessage},t(`codex_quota.empty_windows`))),a(o,null,...d)):(d.push(...s.map(e=>{let n=e.usedPercent,o=n===null?null:Math.max(0,Math.min(100,n)),s=o===null?null:Math.max(0,Math.min(100,100-o)),c=s===null?`--`:`${Math.round(s)}%`,l=e.labelKey?t(e.labelKey,e.labelParams):e.label;return a(`div`,{key:e.id,className:r.quotaRow},a(`div`,{className:r.quotaRowHeader},a(`span`,{className:r.quotaModel},l),a(`div`,{className:r.quotaMeta},a(`span`,{className:r.quotaPercent},c),a(`span`,{className:r.quotaReset},e.resetLabel))),a(i,{percent:s,highThreshold:jx,mediumThreshold:Mx}))})),a(o,null,...d))")

	got := string(patchManagementControlPanelHTML(input))
	for _, want := range []string{
		"codexBlocked=codexZero.length>0",
		"key:`codex-unavailable`",
		"codex_quota.unavailable_due_zero_window",
		"barPercent=codexBlocked?0:n",
		"codexBlocked&&n>0?t(`codex_quota.window_blocked`",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("patched HTML missing %q in %q", want, got)
		}
	}
	for _, old := range []string{
		"d.push(...s.map(e=>{let n=e.usedPercent",
		"percent:s,highThreshold:jx",
	} {
		if strings.Contains(got, old) {
			t.Fatalf("patched HTML still contains %q in %q", old, got)
		}
	}
}

func TestAmpProviderModelRoutes(t *testing.T) {
	testCases := []struct {
		name         string
		path         string
		wantStatus   int
		wantContains string
	}{
		{
			name:         "openai root models",
			path:         "/api/provider/openai/models",
			wantStatus:   http.StatusOK,
			wantContains: `"object":"list"`,
		},
		{
			name:         "groq root models",
			path:         "/api/provider/groq/models",
			wantStatus:   http.StatusOK,
			wantContains: `"object":"list"`,
		},
		{
			name:         "openai models",
			path:         "/api/provider/openai/v1/models",
			wantStatus:   http.StatusOK,
			wantContains: `"object":"list"`,
		},
		{
			name:         "anthropic models",
			path:         "/api/provider/anthropic/v1/models",
			wantStatus:   http.StatusOK,
			wantContains: `"data"`,
		},
		{
			name:         "google models v1",
			path:         "/api/provider/google/v1/models",
			wantStatus:   http.StatusOK,
			wantContains: `"models"`,
		},
		{
			name:         "google models v1beta",
			path:         "/api/provider/google/v1beta/models",
			wantStatus:   http.StatusOK,
			wantContains: `"models"`,
		},
	}

	for _, tc := range testCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			server := newTestServer(t)

			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			req.Header.Set("Authorization", "Bearer test-key")

			rr := httptest.NewRecorder()
			server.engine.ServeHTTP(rr, req)

			if rr.Code != tc.wantStatus {
				t.Fatalf("unexpected status code for %s: got %d want %d; body=%s", tc.path, rr.Code, tc.wantStatus, rr.Body.String())
			}
			if body := rr.Body.String(); !strings.Contains(body, tc.wantContains) {
				t.Fatalf("response body for %s missing %q: %s", tc.path, tc.wantContains, body)
			}
		})
	}
}

func TestModelsWithClientVersionReturnsCodexCatalog(t *testing.T) {
	modelRegistry := registry.GetGlobalRegistry()
	clientID := "test-client-version-catalog"
	modelRegistry.RegisterClient(clientID, "openai", []*registry.ModelInfo{
		{
			ID:            "gpt-5.5",
			Object:        "model",
			Created:       1776902400,
			OwnedBy:       "openai",
			Type:          "openai",
			DisplayName:   "GPT 5.5",
			Description:   "Frontier model for complex coding, research, and real-world work.",
			ContextLength: 272000,
			Thinking:      &registry.ThinkingSupport{Levels: []string{"low", "medium", "high", "xhigh"}},
		},
		{
			ID:            "custom-codex-model-test",
			Object:        "model",
			OwnedBy:       "test",
			Type:          "openai",
			DisplayName:   "Custom Codex Model",
			Description:   "Custom model from registry",
			ContextLength: 123456,
			Thinking:      &registry.ThinkingSupport{Levels: []string{"none", "minimal", "low", "medium", "unsupported", "high", "xhigh"}},
		},
		{ID: "grok-imagine-image-quality", Object: "model", OwnedBy: "xai", Type: "openai"},
		{ID: "gpt-image-2", Object: "model", OwnedBy: "openai", Type: "openai"},
		{ID: "grok-imagine-image", Object: "model", OwnedBy: "xai", Type: "openai"},
		{ID: "grok-imagine-video", Object: "model", OwnedBy: "xai", Type: "openai"},
		{ID: "grok-imagine-video-1.5-preview", Object: "model", OwnedBy: "xai", Type: "openai"},
	})
	t.Cleanup(func() {
		modelRegistry.UnregisterClient(clientID)
	})

	server := newTestServer(t)

	req := httptest.NewRequest(http.MethodGet, "/v1/models?client_version", nil)
	req.Header.Set("Authorization", "Bearer test-key")
	req.Header.Set("User-Agent", "claude-cli/1.0")

	rr := httptest.NewRecorder()
	server.engine.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d body=%s", rr.Code, http.StatusOK, rr.Body.String())
	}

	var resp struct {
		Models []map[string]any `json:"models"`
		Object string           `json:"object"`
		Data   []any            `json:"data"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to parse response JSON: %v; body=%s", err, rr.Body.String())
	}
	if resp.Object != "" || resp.Data != nil {
		t.Fatalf("expected codex catalog format without object/data, got object=%q data=%v", resp.Object, resp.Data)
	}
	if len(resp.Models) == 0 {
		t.Fatal("expected codex catalog models")
	}

	var gpt55 map[string]any
	var custom map[string]any
	for _, model := range resp.Models {
		switch slug, _ := model["slug"].(string); slug {
		case "gpt-5.5":
			gpt55 = model
		case "custom-codex-model-test":
			custom = model
		}
	}
	if gpt55 == nil {
		t.Fatal("expected gpt-5.5 codex catalog entry")
	}
	if _, ok := gpt55["minimal_client_version"]; !ok {
		t.Fatal("expected minimal_client_version in codex catalog")
	}
	serviceTiers, ok := gpt55["service_tiers"].([]any)
	if !ok || len(serviceTiers) != 1 {
		t.Fatalf("expected gpt-5.5 priority service tier, got %#v", gpt55["service_tiers"])
	}
	if custom == nil {
		t.Fatal("expected custom model codex catalog entry")
	}
	if got, _ := custom["display_name"].(string); got != "Custom Codex Model" {
		t.Fatalf("custom display_name = %q, want Custom Codex Model", got)
	}
	if got, _ := custom["description"].(string); got != "Custom model from registry" {
		t.Fatalf("custom description = %q, want Custom model from registry", got)
	}
	if got, _ := custom["context_window"].(float64); got != 123456 {
		t.Fatalf("custom context_window = %v, want 123456", custom["context_window"])
	}
	assertCodexSupportedReasoningLevels(t, custom, []string{"none", "low", "medium", "high", "xhigh"})
	if custom["base_instructions"] != gpt55["base_instructions"] {
		t.Fatal("expected custom model to use gpt-5.5 base_instructions fallback")
	}
	if _, ok := custom["available_in_plans"].([]any); !ok {
		t.Fatalf("expected custom model to use gpt-5.5 available_in_plans fallback, got %#v", custom["available_in_plans"])
	}
	if got, _ := custom["prefer_websockets"].(bool); got {
		t.Fatalf("custom prefer_websockets = %v, want false", custom["prefer_websockets"])
	}
	if _, ok := custom["apply_patch_tool_type"]; ok {
		t.Fatal("expected custom model to omit apply_patch_tool_type")
	}
	if _, ok := custom["upgrade"]; ok {
		t.Fatal("expected custom model to omit upgrade")
	}
	if _, ok := custom["availability_nux"]; ok {
		t.Fatal("expected custom model to omit availability_nux")
	}

	hiddenModels := map[string]bool{
		"grok-imagine-image-quality":     false,
		"gpt-image-2":                    false,
		"grok-imagine-image":             false,
		"grok-imagine-video":             false,
		"grok-imagine-video-1.5-preview": false,
	}
	for _, model := range resp.Models {
		slug, _ := model["slug"].(string)
		if _, ok := hiddenModels[slug]; !ok {
			continue
		}
		if visibility, _ := model["visibility"].(string); visibility != "hide" {
			t.Fatalf("%s visibility = %q, want hide", slug, visibility)
		}
		hiddenModels[slug] = true
	}
	for slug, found := range hiddenModels {
		if !found {
			t.Fatalf("expected hidden model %s in codex catalog", slug)
		}
	}
}

func assertCodexSupportedReasoningLevels(t *testing.T, model map[string]any, want []string) {
	t.Helper()

	rawLevels, ok := model["supported_reasoning_levels"].([]any)
	if !ok {
		t.Fatalf("expected supported_reasoning_levels, got %#v", model["supported_reasoning_levels"])
	}
	if len(rawLevels) != len(want) {
		t.Fatalf("supported_reasoning_levels length = %d, want %d: %#v", len(rawLevels), len(want), rawLevels)
	}
	for index, rawLevel := range rawLevels {
		levelEntry, ok := rawLevel.(map[string]any)
		if !ok {
			t.Fatalf("supported_reasoning_levels[%d] = %#v, want object", index, rawLevel)
		}
		if got, _ := levelEntry["effort"].(string); got != want[index] {
			t.Fatalf("supported_reasoning_levels[%d].effort = %q, want %q", index, got, want[index])
		}
	}
}

func TestDefaultRequestLoggerFactory_UsesResolvedLogDirectory(t *testing.T) {
	t.Setenv("WRITABLE_PATH", "")
	t.Setenv("writable_path", "")

	originalWD, errGetwd := os.Getwd()
	if errGetwd != nil {
		t.Fatalf("failed to get current working directory: %v", errGetwd)
	}

	tmpDir := t.TempDir()
	if errChdir := os.Chdir(tmpDir); errChdir != nil {
		t.Fatalf("failed to switch working directory: %v", errChdir)
	}
	defer func() {
		if errChdirBack := os.Chdir(originalWD); errChdirBack != nil {
			t.Fatalf("failed to restore working directory: %v", errChdirBack)
		}
	}()

	// Force ResolveLogDirectory to fallback to auth-dir/logs by making ./logs not a writable directory.
	if errWriteFile := os.WriteFile(filepath.Join(tmpDir, "logs"), []byte("not-a-directory"), 0o644); errWriteFile != nil {
		t.Fatalf("failed to create blocking logs file: %v", errWriteFile)
	}

	configDir := filepath.Join(tmpDir, "config")
	if errMkdirConfig := os.MkdirAll(configDir, 0o755); errMkdirConfig != nil {
		t.Fatalf("failed to create config dir: %v", errMkdirConfig)
	}
	configPath := filepath.Join(configDir, "config.yaml")

	authDir := filepath.Join(tmpDir, "auth")
	if errMkdirAuth := os.MkdirAll(authDir, 0o700); errMkdirAuth != nil {
		t.Fatalf("failed to create auth dir: %v", errMkdirAuth)
	}

	cfg := &proxyconfig.Config{
		SDKConfig: proxyconfig.SDKConfig{
			RequestLog: false,
		},
		AuthDir:           authDir,
		ErrorLogsMaxFiles: 10,
	}

	logger := defaultRequestLoggerFactory(cfg, configPath)
	fileLogger, ok := logger.(*internallogging.FileRequestLogger)
	if !ok {
		t.Fatalf("expected *FileRequestLogger, got %T", logger)
	}

	errLog := fileLogger.LogRequestWithOptions(
		"/v1/chat/completions",
		http.MethodPost,
		map[string][]string{"Content-Type": []string{"application/json"}},
		[]byte(`{"input":"hello"}`),
		http.StatusBadGateway,
		map[string][]string{"Content-Type": []string{"application/json"}},
		[]byte(`{"error":"upstream failure"}`),
		nil,
		nil,
		nil,
		nil,
		nil,
		true,
		"issue-1711",
		time.Now(),
		time.Now(),
	)
	if errLog != nil {
		t.Fatalf("failed to write forced error request log: %v", errLog)
	}

	authLogsDir := filepath.Join(authDir, "logs")
	authEntries, errReadAuthDir := os.ReadDir(authLogsDir)
	if errReadAuthDir != nil {
		t.Fatalf("failed to read auth logs dir %s: %v", authLogsDir, errReadAuthDir)
	}
	foundErrorLogInAuthDir := false
	for _, entry := range authEntries {
		if strings.HasPrefix(entry.Name(), "error-") && strings.HasSuffix(entry.Name(), ".log") {
			foundErrorLogInAuthDir = true
			break
		}
	}
	if !foundErrorLogInAuthDir {
		t.Fatalf("expected forced error log in auth fallback dir %s, got entries: %+v", authLogsDir, authEntries)
	}

	configLogsDir := filepath.Join(configDir, "logs")
	configEntries, errReadConfigDir := os.ReadDir(configLogsDir)
	if errReadConfigDir != nil && !os.IsNotExist(errReadConfigDir) {
		t.Fatalf("failed to inspect config logs dir %s: %v", configLogsDir, errReadConfigDir)
	}
	for _, entry := range configEntries {
		if strings.HasPrefix(entry.Name(), "error-") && strings.HasSuffix(entry.Name(), ".log") {
			t.Fatalf("unexpected forced error log in config dir %s", configLogsDir)
		}
	}
}
