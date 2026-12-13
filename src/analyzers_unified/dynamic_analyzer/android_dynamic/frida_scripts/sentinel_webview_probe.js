/*
 * sentinel_webview_probe.js — WebView dynamic audit hook (P3-2)
 * =============================================================
 * Loaded by WebViewProbeRunner under certus/Frida AFTER the Java bridge
 * (stnel_global.load_java_bridge()) is prepended, so Java.* is available.
 *
 * Hooks the Android WebView surface to dynamically CONFIRM the static
 * WEBVIEW_* findings (P3-1 webview_bridge_auditor):
 *   - WebView.loadUrl / postUrl        → which URLs the app loads
 *   - WebView.evaluateJavascript       → JS injected at runtime (+ preview)
 *   - WebView.addJavascriptInterface   → native bridges exposed to JS (+ name)
 *   - WebViewClient.onPageStarted/onPageFinished → page lifecycle (fires on the
 *     subclass's super.onPage* call; this.getClass() gives the RUNTIME class so an
 *     onPageStarted in e.g. browser/webview/b can be attributed to that class)
 *
 * Each hook emits a structured message via send(); the host runner parses them into
 * findings carrying real execution_proof (pid/timestamp/url/class). The hook is PASSIVE:
 * it does not inject probe JS into the page (that re-entered the hooked evaluateJavascript
 * and produced sentinel-self false positives) — bridge reachability is captured directly
 * via the addJavascriptInterface hook instead.
 */

Java.perform(function () {
    function emit(o) {
        o.__sentinel_webview__ = true;
        o.ts = Date.now();
        send(o);
    }
    function clsName(obj) {
        try { return obj.getClass().getName(); } catch (e) { return "?"; }
    }

    // ── WebView hooks ─────────────────────────────────────────────────────────
    try {
        var WebView = Java.use("android.webkit.WebView");

        WebView.loadUrl.overload("java.lang.String").implementation = function (url) {
            emit({ event: "loadUrl", url: url, cls: clsName(this) });
            return this.loadUrl(url);
        };
        try {
            WebView.loadUrl.overload("java.lang.String", "java.util.Map").implementation = function (url, h) {
                emit({ event: "loadUrl", url: url, cls: clsName(this) });
                return this.loadUrl(url, h);
            };
        } catch (e) { /* overload may be absent */ }

        WebView.evaluateJavascript.overload("java.lang.String", "android.webkit.ValueCallback")
            .implementation = function (script, cb) {
                var s = script ? script.toString() : "";
                // never report the sentinel's own probe injection (observer effect)
                if (s.indexOf("__SENTINEL__") === -1) {
                    emit({ event: "evaluateJavascript", preview: s.substring(0, 240), cls: clsName(this) });
                }
                return this.evaluateJavascript(script, cb);
            };

        WebView.addJavascriptInterface.overload("java.lang.Object", "java.lang.String")
            .implementation = function (obj, name) {
                emit({ event: "addJavascriptInterface", name: name, bridgeCls: clsName(obj) });
                return this.addJavascriptInterface(obj, name);
            };
    } catch (e) {
        emit({ event: "error", where: "WebView", msg: String(e) });
    }

    // ── WebViewClient lifecycle (fires via the subclass super.onPage* call) ─────
    try {
        var WVC = Java.use("android.webkit.WebViewClient");

        WVC.onPageStarted.overload("android.webkit.WebView", "java.lang.String", "android.graphics.Bitmap")
            .implementation = function (wv, url, fav) {
                emit({ event: "onPageStarted", url: url, cls: clsName(this) });
                return this.onPageStarted(wv, url, fav);
            };

        WVC.onPageFinished.overload("android.webkit.WebView", "java.lang.String")
            .implementation = function (wv, url) {
                emit({ event: "onPageFinished", url: url, cls: clsName(this) });
                return this.onPageFinished(wv, url);
            };
    } catch (e) {
        emit({ event: "error", where: "WebViewClient", msg: String(e) });
    }

    emit({ event: "ready" });
});
