// 用法：在仓库根目录执行 node tests/page_test.js
// 取出页面上真实的脚本，用替身控件执行，检查分享链接的导入导出、选择面板的位置和分流页的前置
const fs = require("fs");
const vm = require("vm");
const SRC = process.env.PASSWALL_SRC || "luci-app-passwall/luasrc";
const VIEW = SRC + "/view/passwall/";
let total = 0, failed = 0;
function eq(name, got, want) {
	total++;
	if (JSON.stringify(got) !== JSON.stringify(want)) {
		failed++;
		console.log(`FAIL ${name}\n  got:  ${JSON.stringify(got)}\n  want: ${JSON.stringify(want)}`);
	}
}

const SELECTS = {
	type: ["SS-Rust", "SSR", "Xray", "sing-box", "Hysteria2", "Socks"],
	xray_protocol: ["vmess", "vless", "http", "socks", "shadowsocks", "trojan", "wireguard", "hysteria2", "masque"],
	singbox_protocol: ["socks", "http", "shadowsocks", "vmess", "trojan", "wireguard", "vless", "hysteria2", "tuic", "anytls", "naive"],
	xray_transport: ["raw", "mkcp", "ws", "grpc", "httpupgrade", "xhttp"],
	singbox_transport: ["tcp", "http", "ws", "httpupgrade", "quic", "grpc"]
};
const CHECKBOX = /_(tls|reality|ech|utls|uot|tcp_fast_open|naive_quic|snell_reuse|plugin_enabled|shadowtls|masque_warp|use_\w+|tls_allowInsecure|tls_disable_sni|hysteria2_realms)$/;
const source = fs.readFileSync(VIEW + "node_config/link_share_man.htm", "utf8");
const script = source.slice(source.indexOf("//<![CDATA["), source.indexOf("//]]>"))
	.replace(/<%=api\.to_js\(self\.section\.only_protocol == true\)%>/g, "ONLY_PROTOCOL")
	.replace(/<%=api\.to_js\((has_\w+) or ""\)%>/g, (_, name) => "CORES." + name)
	.replace(/<%=self\.value%>/g, "node1").replace(/<%=(?:self\.option|config)%>/g, "passwall")
	.replace(/<%=(\w+_type)%>/g, (_, name) => `\${${name}}`).replace(/"\$\{(\w+)\}"/g, "TYPES.$1")
	.replace(/<%:(.*?)%>/g, "$1").replace(/<%=.*?%>/g, "");

// 每个设置都当作页面上有的控件；列表由 setValue 写入
function open(type, options = {}) {
	const controls = {}, lists = {}, status = { innerHTML: "" }, preview = [], alerts = [];
	const get = name => {
		name = name.replace("cbid.passwall.node1.", "");
		if ((options.missing || []).includes(name) || lists[name]) return undefined;
		return controls[name] = controls[name] || { name, type: SELECTS[name] ? "select-one" : CHECKBOX.test(name) ? "checkbox" : "text", value: "", checked: false,
			options: (SELECTS[name] || []).map(value => ({ value })), closest: () => null, dispatchEvent() {}, focus() {}, blur() {} };
	};
	const list = name => ({ name, closest: () => ({ querySelector: () => ({ getAttribute: () => "cbid.passwall.node1." + name }) }), dispatchEvent() {} });
	const env = {
		console: { error() {} }, URL, TextEncoder, Event: class {}, encodeURIComponent, decodeURIComponent, encodeURI, unescape, escape,
		btoa: text => Buffer.from(text, "latin1").toString("base64"),
		atob: text => { if (!/^[A-Za-z0-9+/]*={0,2}$/.test(text) || text.length % 4 === 1) throw new Error("atob"); return Buffer.from(text, "base64").toString("latin1"); },
		ONLY_PROTOCOL: options.only_protocol || false, alert: text => alerts.push(text),
		CORES: Object.assign({ has_xray: "xray", has_singbox: "sing-box", has_hysteria2: "hysteria" }, options.cores),
		TYPES: Object.assign({ ss_type: "shadowsocks-rust", trojan_type: "sing-box", vmess_type: "xray", vless_type: "xray", hysteria2_type: "sing-box", other_type: "sing-box" }, options.types),
		sessionStorage: { setItem() {}, removeItem() {} }, pwPreview: params => preview.push(params), pwEscape: text => text.replace(/</g, "&lt;"),
		getOption: (_, __, name) => get(name),
		L: { dom: { callClassMethod: (node, method, values) => { lists[node.name] = values; } } },
		document: {
			getElementById: id => id === "passwall-status" ? status : get(id),
			getElementsByClassName: () => [], querySelector: () => null,
			getElementsByName: id => { const name = id.replace("cbid.passwall.node1.", ""); return lists[name] ? lists[name].map(value => ({ value })) : [get(name)].filter(Boolean); },
			querySelectorAll: () => ["xray_", "singbox_"].flatMap(p => ["tcp_guise_http_host", "tcp_guise_http_path", "wireguard_local_address", "masque_warp_address", "http_host"].map(n => list(p + n)))
		}
	};
	vm.createContext(env);
	vm.runInContext(script, env);
	get("type").value = type;
	const page = { controls, lists, status, preview, alerts, env };
	page.values = (...names) => names.map(name => lists[name] ? lists[name].join(",") : CHECKBOX.test(name) ? !!controls[name]?.checked : controls[name]?.value ?? "");
	return page;
}
function run(page, name, ...args) {
	try {
		return page.env[name](...args);
	} catch (error) {
		page.status.innerHTML = "脚本错误：" + error.message;
	}
}
// 与真实页面相同：先得出要用的类型，按它重新载入页面后再导入
function load(link, options = {}) {
	const first = open("", options);
	run(first, "fromUrl", link);
	if (!first.preview[0]) return first;
	const page = open(first.preview[0].type, options);
	run(page, "fromUrl", link, true);
	return page;
}
const base64 = text => Buffer.from(text).toString("base64");
const vmess = info => "vmess://" + base64(JSON.stringify(Object.assign({ v: "2", ps: "备注", add: "example.com", port: 443, id: "uuid" }, info)));
const ID = "11111111-1111-4111-8111-111111111111";

// 每条：名称、链接、各设置应有的值。默认与订阅解析同一条链接的结果一致
const CASES = [
	["VLESS 没有 type", `vless://${ID}@example.com:443#n1`, { type: "Xray", remarks: "n1", xray_protocol: "vless", xray_uuid: ID, xray_address: "example.com", xray_port: "443", xray_transport: "raw", xray_tcp_guise: "none" }],
	["路径里有没编码的 ? 和 =，后面的参数不能丢", `vless://${ID}@example.com:443?type=ws&path=/?ed=2560&host=a.example.com&security=tls&sni=b.example.com#n2`,
		{ xray_transport: "ws", xray_ws_path: "/?ed=2560", xray_ws_host: "a.example.com", xray_tls: true, xray_tls_serverName: "b.example.com" }],
	["没有 sni 时用 host", `vless://${ID}@192.0.2.1:443?type=httpupgrade&host=a.example.com&path=%2Fp&security=tls#n3`, { xray_httpupgrade_host: "a.example.com", xray_httpupgrade_path: "/p", xray_tls_serverName: "a.example.com" }],
	["Base64 参数值末尾的 = 和里面的 + 保留", `vless://${ID}@example.com:443?security=tls&ech=AEX+DQBB==&tfo=0#n4`, { xray_ech: true, xray_ech_config: "AEX+DQBB==", xray_tcp_fast_open: false }],
	["IPv6 地址，备注里有没编码的 %", `vless://${ID}@[2001:db8::1]:443?security=reality&pbk=k&spx=%2F&sni=a.example.com#节省50%`, { remarks: "节省50%", xray_address: "2001:db8::1", xray_reality: true, xray_reality_spiderX: "/" }],
	["备注和参数里有网址", `vless://${ID}@example.com:443?type=ws&path=/x://y#见 http://example.com`, { remarks: "见 http://example.com", xray_ws_path: "/x://y" }],
	["VMess 没有 net", vmess({}), { type: "Xray", remarks: "备注", xray_uuid: "uuid", xray_transport: "raw", xray_tcp_guise: "none" }],
	["VMess 没有 host、path、备注", vmess({ net: "ws", ps: undefined }), { remarks: "", xray_transport: "ws", xray_ws_host: "", xray_ws_path: "" }],
	["VMess 带 HTTP 伪装的 TCP", vmess({ net: "http", host: "a.example.com", path: "/a" }), { xray_transport: "raw", xray_tcp_guise: "http", xray_tcp_guise_http_host: "a.example.com", xray_tcp_guise_http_path: "/a" }],
	["VMess HTTP/2", vmess({ net: "h2", host: "a.example.com", path: "/a", tls: "tls" }), { xray_transport: "xhttp", xray_xhttp_mode: "stream-one", xray_xhttp_host: "a.example.com", xray_tls_serverName: "a.example.com" }],
	["VMess XHTTP", vmess({ net: "xhttp", type: "packet-up", host: "a.example.com", path: "/a" }), { xray_transport: "xhttp", xray_xhttp_mode: "packet-up", xray_xhttp_host: "a.example.com", xray_xhttp_path: "/a" }],
	["VMess 另一种格式，第一个参数不能丢", `vmess://${base64(`auto:${ID}@example.com:443`)}?remarks=abc&obfs=websocket&path=%2Fp&obfsParam=h.example.com&tls=1`, { remarks: "abc", xray_uuid: ID, xray_security: "auto", xray_transport: "ws", xray_ws_host: "h.example.com", xray_ws_path: "/p", xray_tls: true }],
	["Trojan 密码里有冒号", "trojan://pa:ss@example.com:443?type=ws&path=/?ed=1&host=a.example.com#t1", { type: "sing-box", singbox_password: "pa:ss", singbox_ws_path: "/?ed=1", singbox_ws_host: "a.example.com" }],
	["Trojan HTTPUpgrade", "trojan://p%40s@example.com:443?type=httpupgrade&host=a.example.com&path=%2Fa#t2", { singbox_password: "p@s", singbox_transport: "httpupgrade", singbox_httpupgrade_host: "a.example.com", singbox_httpupgrade_path: "/a" }],
	["SS 地址是 IPv6", `ss://${base64("aes-256-gcm:pw")}@[2001:db8::1]:8388#s1`, { type: "SS-Rust", ssrust_address: "2001:db8::1", ssrust_port: "8388", ssrust_password: "pw", ssrust_method: "aes-256-gcm" }],
	["SS 端口后面有斜杠", `ss://${base64("aes-256-gcm:pw")}@example.com:8388/#s2`, { ssrust_address: "example.com", ssrust_port: "8388" }],
	["SS 旧格式，密码里有 @，地址是 IPv6", `ss://${base64("aes-256-gcm:p@w@[2001:db8::1]:8388")}#100%`, { remarks: "100%", ssrust_address: "2001:db8::1", ssrust_port: "8388", ssrust_password: "p@w" }],
	["SS 密码里有中文", `ss://${base64("aes-256-gcm:密码")}@example.com:8388#s3`, { ssrust_method: "aes-256-gcm", ssrust_password: "密码" }],
	["SSR 密码和参数里有中文", `ssr://${base64(`example.com:8388:origin:aes-256-cfb:plain:${base64("密码")}/?obfsparam=${base64("参数")}&remarks=${base64("备注")}`)}`, { type: "SSR", remarks: "备注", ssr_password: "密码", ssr_obfs_param: "参数" }],
	["VMess 用 - 和 _ 代替 + 和 /", "vmess://" + vmess({ ps: "a>>>???" }).slice(8).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""), { remarks: "a>>>???", xray_uuid: "uuid" }],
	["Hysteria2 用户名和密码", "hysteria2://user:pass@example.com:443?obfs=salamander&obfs-password=a=b#h1", { singbox_protocol: "hysteria2", singbox_hysteria2_auth_password: "user:pass", singbox_hysteria2_obfs_password: "a=b" }],
	["AnyTLS 密码要解码", "anytls://p%40ss%3D@example.com:443#a1", { singbox_protocol: "anytls", singbox_password: "p@ss=" }],
	["VMess 另一种格式，没有伪装", `vmess://${base64(`auto:${ID}@example.com:443`)}?remarks=abc&obfs=none&tls=1&peer=s.example.com`, { xray_transport: "raw", xray_tcp_guise: "none", xray_tls: true, xray_tls_serverName: "s.example.com" }],
	["TUIC 密码里有冒号", `tuic://${ID}:p%3Aw@example.com:443?pinSHA256=AB#u1`, { singbox_uuid: ID, singbox_password: "p:w", singbox_tls_pinSHA256: "AB" }],
	["TUIC 带 ECH", `tuic://${ID}:pw@example.com:443?sni=s.example.com&ech=AEX%2BDQBB%3D%3D#u2`, { singbox_ech: true, singbox_ech_config: "AEX+DQBB==" }],
	["SS HTTPUpgrade（Xray）", `ss://${base64("aes-256-gcm:pw")}@example.com:443?type=httpupgrade&host=h.example.com&path=%2Fa&security=tls#s4`,
		{ type: "Xray", xray_transport: "httpupgrade", xray_httpupgrade_host: "h.example.com", xray_httpupgrade_path: "/a", xray_tls: true }, { types: { ss_type: "xray" }, missing: ["xray_plugin"] }],
	// Shadowsocks 的传输方式、伪装、TLS 和 FinalMask 只有 Xray 支持，选用其他程序时改用 Xray
	["SS HTTPUpgrade，选用 sing-box", `ss://${base64("aes-256-gcm:pw")}@example.com:443?type=httpupgrade&host=h.example.com&path=%2Fa#s5`,
		{ type: "Xray", xray_protocol: "shadowsocks", xray_transport: "httpupgrade", xray_httpupgrade_host: "h.example.com", xray_httpupgrade_path: "/a" }, { types: { ss_type: "sing-box" }, missing: ["xray_plugin"] }],
	["SS WebSocket，选用 SS-Rust", `ss://${base64("aes-256-gcm:pw")}@example.com:443?type=WS&host=h.example.com&path=%2Fa#s6`, { type: "Xray", xray_transport: "ws", xray_ws_host: "h.example.com", xray_ws_path: "/a" }, { missing: ["xray_plugin"] }],
	["SS 只写了 TLS", `ss://${base64("aes-256-gcm:pw")}@example.com:443?security=tls&sni=s.example.com#s7`, { type: "Xray", xray_transport: "raw", xray_tls: true, xray_tls_serverName: "s.example.com" }, { missing: ["xray_plugin"] }],
	["SS HTTP 伪装", `ss://${base64("aes-256-gcm:pw")}@example.com:443?type=tcp&headerType=http&host=h.example.com#s8`, { type: "Xray", xray_transport: "raw", xray_tcp_guise: "http", xray_tcp_guise_http_host: "h.example.com" }, { missing: ["xray_plugin"] }],
	["SS FinalMask", `ss://${base64("aes-256-gcm:pw")}@example.com:443?fm=%7B%22tcp%22%3A%5B%5D%7D#s9`, { type: "Xray", xray_use_finalmask: true, xray_finalmask: '{"tcp":[]}' }, { missing: ["xray_plugin"] }],
	["SS 没有插件", `ss://${base64("aes-256-gcm:pw")}@example.com:443?plugin=none&type=ws&path=%2Fa#s10`, { type: "Xray", xray_transport: "ws", xray_ws_path: "/a" }, { missing: ["xray_plugin"] }],
	["SS 普通 TCP，选用 SS-Rust", `ss://${base64("aes-256-gcm:pw")}@example.com:443?type=tcp&headerType=none&security=none#s11`, { type: "SS-Rust", ssrust_address: "example.com", ssrust_password: "pw" }, { missing: ["ssrust_transport", "ssrust_tls"] }],
	["SS 普通 TCP，选用 sing-box", `ss://${base64("aes-256-gcm:pw")}@example.com:443?type=none&udp=1#s12`, { type: "sing-box", singbox_protocol: "shadowsocks", singbox_password: "pw", singbox_uot: true },
		{ types: { ss_type: "sing-box" }, missing: ["singbox_plugin", "singbox_transport", "singbox_tcp_guise", "singbox_tls", "singbox_reality"] }],
	["SS 有插件，传输方式由插件处理", `ss://${base64("aes-256-gcm:pw")}@example.com:443?plugin=v2ray-plugin%3Bmode%3Dwebsocket&type=ws#s13`, { type: "SS-Rust", ssrust_plugin: "v2ray-plugin", ssrust_plugin_opts: "mode=websocket" }],
	["VLESS 传输方式写成 none", `vless://${ID}@example.com:443?type=none#n4`, { xray_transport: "raw", xray_tcp_guise: "none" }],
	["WireGuard 地址列表", "wireguard://QUJD%3D@example.com:51820?publickey=UFVC=&address=10.0.0.2/32,2001:db8::2/128#w1", { singbox_wireguard_secret_key: "QUJD=", singbox_wireguard_public_key: "UFVC=", singbox_wireguard_local_address: "10.0.0.2/32,2001:db8::2/128" }]
];
for (const [name, link, want, options] of CASES) {
	const page = load(link, options), names = Object.keys(want);
	eq(name, [page.status.innerHTML.includes("Import Finished"), ...page.values(...names)], [true, ...Object.values(want)]);
	eq(name + "：不能把 undefined 写进页面", Object.values(page.controls).filter(item => /undefined|null/.test(String(item.value))).map(item => item.name), []);
	// 导出后再导入，这些设置不变
	const again = load(run(page, "buildUrl", null, "passwall", "node1") || "", options);
	eq(name + "：导出后再导入", again.values(...names), page.values(...names));
}

// 链接不完整或当前核心不支持时要有提示，并且不改动页面
for (const [name, link, text, options] of [
	["不完整的链接", "vless://abc", "Invalid Share URL Format"],
	["没有密码", "trojan://example.com:443", "Invalid Share URL Format"],
	["损坏的内容", "ss://%%%", "Invalid Share URL Format"],
	["损坏的 VMess", "vmess://%%%", "Invalid Share URL Format"],
	["不是链接", "hello", "Invalid Share URL Format"],
	["核心不支持的协议", "snell://x@example.com:443?version=4#s", "Not a supported scheme: snell"],
	["核心不支持的传输方式", "trojan://pw@example.com:443?type=<b>#t", "Not a supported scheme: &lt;b>"],
	["没有安装 Xray 时 SS 的传输方式", `ss://${base64("aes-256-gcm:pw")}@example.com:443?type=ws#s`, "Not a supported scheme: Shadowsocks ws", { cores: { has_xray: "" } }],
	["没有安装 Xray 时 SS 的 TLS", `ss://${base64("aes-256-gcm:pw")}@example.com:443?security=tls#s`, "Not a supported scheme: Shadowsocks tls", { types: { ss_type: "sing-box" }, cores: { has_xray: "" } }],
	["页面不能导入的链接", "hysteria://example.com:443?auth=x#h", "Not a supported scheme: hysteria"],
	["没有安装对应的程序", `tuic://${ID}:pw@example.com:443#u`, "Not a supported scheme: tuic", { cores: { has_singbox: "" } }]
]) {
	const page = load(link, options);
	eq(name, [page.status.innerHTML.includes(text), page.controls.remarks?.value ?? ""], [true, ""]);
}

// 换类型时先按目标类型和协议重新载入页面，不写其他设置；只显示协议的页面，类型相同也要重新载入
for (const [name, type, link, want, options] of [
	["换类型", "SSR", `vless://${ID}@example.com:443#x`, { type: "Xray", protocol: "vless" }],
	["只显示协议", "sing-box", "anytls://p@example.com:443#x", { type: "sing-box", protocol: "anytls" }, { only_protocol: true }]
]) {
	const page = open(type, options);
	run(page, "fromUrl", link);
	eq(name, [page.preview, page.controls.remarks?.value], [[want], undefined]);
}
const realms = open("Hysteria2");
realms.controls.hysteria2_realms = { checked: true };
eq("Realms 没有对应的链接格式，导出时说明", [run(realms, "buildUrl", null, "passwall", "node1"), realms.alerts.length], [false, 1]);

// 选择面板不能超出屏幕：控件从屏幕上方移到下方，左右移动，面板四边都要在屏幕内
function place(screen, control, content, maxHeight = 550) {
	const px = (value, other) => value === undefined ? other : parseFloat(value), style = {};
	const head = 45;
	const list = { get clientHeight() { return panel.offsetHeight - head; }, scrollHeight: content.height };
	const panel = { style, querySelector: () => list,
		get offsetHeight() { return Math.max(Math.min(head + content.height, px(style.maxHeight, 1e9)), px(style.minHeight, 0)); },
		get offsetWidth() { return Math.max(Math.min(content.width, px(style.maxWidth, 1e9)), px(style.minWidth, 0)); } };
	const env = { window: { innerHeight: screen.height }, document: { documentElement: { clientWidth: screen.width, clientHeight: screen.height }, addEventListener() {} } };
	vm.createContext(env);
	vm.runInContext(fs.readFileSync(SRC + "/../htdocs/luci-static/resources/view/passwall/func.js", "utf8"), env);
	env.pwPlacePanel(panel, { getBoundingClientRect: () => ({ left: control.left, top: control.top, bottom: control.top + 30, width: control.width }) }, maxHeight, control.width);
	const box = { top: px(style.top), left: px(style.left) };
	return Object.assign(box, { bottom: box.top + panel.offsetHeight, right: box.left + panel.offsetWidth, height: panel.offsetHeight });
}
for (const screen of [{ width: 390, height: 844 }, { width: 844, height: 390 }, { width: 1200, height: 900 }]) {
	for (const content of [{ width: 200, height: 60 }, { width: 900, height: 2000 }]) {
		const outside = [];
		for (let top = -40; top < screen.height + 20; top += 5) for (const left of [0, screen.width / 2, screen.width - 150]) {
			const box = place(screen, { left, top, width: 148 }, content);
			if (!(box.top >= 0 && box.left >= 0 && box.right <= screen.width && box.bottom <= screen.height)) outside.push([top, left, box]);
		}
		eq(`${screen.width}x${screen.height} 的屏幕，候选${content.height > 1000 ? "很多" : "很少"}：面板不超出屏幕`, outside.slice(0, 2), []);
	}
}
const high = { width: 1200, height: 900 }, many = { width: 300, height: 2000 }, few = { width: 300, height: 100 };
eq("下面放得下时放在控件下面", place(high, { left: 100, top: 100, width: 200 }, few).top, 132);
eq("下面放不下时放到控件上面", place(high, { left: 100, top: 800, width: 200 }, few).bottom, 798);
eq("候选很多时最高只到上限", place(high, { left: 100, top: 100, width: 200 }, many).height, 550);

// 表格中的节点选择框：主题的最小宽度（如 Argon 的 7rem）不能当作宽度上限，否则看不到节点名称
function table_limit(theme) {
	const source = fs.readFileSync(SRC + "/view/passwall/cbi/nodes_listvalue_com.htm", "utf8").match(/\n\tfunction lv_adaptiveStyle\(cbid\) \{[\s\S]*?\n\t\}\n/)[0];
	const styleNode = { setAttribute() {} };
	const select = { getElementsByTagName: () => [{}] }, main = { closest: () => ({}) };
	const env = {
		CSS: { escape: text => text }, lv_style2Css: () => "", lv_getColorSchema: () => "dark", lv_lighter: () => "", lv_darker: () => "",
		lv_getNodeSelectorColors: () => ({}),
		window: { getComputedStyle: () => Object.assign({ width: "auto", minWidth: "0px", maxWidth: "none" }, theme) },
		document: { getElementById: id => id === "x" ? select : id === "x.main" ? main : {}, createElement: () => styleNode, head: { querySelector: () => null, appendChild() {} } },
	};
	vm.createContext(env);
	vm.runInContext(source + 'lv_adaptiveStyle("x");', env);
	return styleNode.textContent.match(/max-width: (.*?);/)[1];
}
eq("主题只有最小宽度时，不用它限制选择框", table_limit({ width: "100%", minWidth: "112px" }), "min(100%, max(420px, 112px))");
eq("主题指定了固定宽度或最大宽度时照用", [table_limit({ width: "300px", minWidth: "112px" }), table_limit({ minWidth: "112px", maxWidth: "260px" })], ["300px", "min(100%, 260px)"]);

// 分流页：目标不能接前置时不再提供前置，已有的前置照常显示并提示会断开，绝不清掉；阻断的原因只说明已保存的设置
function shunt_page(rows, no_front_ids) {
	const elements = {}, ready = [];
	function element(id, value = "") {
		const classes = new Set(), listeners = [];
		return elements[id] = { value, style: {}, listeners,
			classList: { toggle: (name, on) => on ? classes.add(name) : classes.delete(name), add: name => classes.add(name), remove: name => classes.delete(name) },
			addEventListener: (type, listener) => { if (type === "change") listeners.push(listener); },
			closest: () => ({ appendChild: child => { elements[child.id] = child; } }),
			get visible() { return !classes.has("shunt_hidden") && this.style.display !== "none"; } };
	}
	const env = {
		window: { lv_dropdown_data: {} }, lv_registerAdaptive() {}, lv_ellipsisByWidth: (_, text) => text, waitForElement() {},
		document: { getElementById: id => elements[id] || null, querySelector: () => null, addEventListener: (_, listener) => ready.push(listener),
			createElement: () => { const item = element("new"); delete elements.new; return item; } }
	};
	vm.createContext(env);
	const read = file => { const text = fs.readFileSync(VIEW + file, "utf8"); return text.slice(text.lastIndexOf("//<![CDATA["), text.lastIndexOf("//]]>")); };
	const selector = read("cbi/nodes_listvalue.htm");
	rows.forEach((row, index) => {
		for (const [option, value] of [["_node", row.node], ["_proxy_tag", row.front]]) {
			const cbid = `cbid.table.${index + 1}.${option}`;
			element(cbid, value);
			for (const part of ["main", "panel", "display", "label", "search", "list"]) element(cbid + "." + part);
			if (row.blocked && option === "_node") element(cbid + ".blocked");
			vm.runInContext(selector.replace(/<%=cbid%>/g, cbid), env);
		}
	});
	vm.runInContext(read("include/shunt_options.htm").replace("<%=self.no_front_ids%>", JSON.stringify(no_front_ids))
		.replace(/<%=api\.to_js\(translate\("(.*?)"\)\)%>/g, (_, text) => JSON.stringify(text)).replace(/<%.*?%>/gs, ""), env);
	element("cbi--"); // 规则表；模板里的配置名和节类型都已去掉
	ready.forEach(listener => listener());
	return {
		// 与选择框相同：先改值，再从隐藏的 select 往上触发 change
		select(row, option, value) {
			const cbid = `cbid.table.${row}.${option}`;
			elements[cbid].value = value;
			for (const item of [elements[cbid], elements[cbid + ".main"]]) item.listeners.forEach(listener => listener());
		},
		// 依次是能否选择前置、前置的值、是否提示会断开、是否显示阻断的原因
		state(row) {
			const id = `cbid.table.${row}.`;
			return [elements[id + "_proxy_tag.main"].visible, elements[id + "_proxy_tag"].value, !!elements[id + "_proxy_tag.tip"]?.visible, !!elements[id + "_node.blocked"]?.visible];
		}
	};
}
{
	const page = shunt_page([{ node: "n1", front: "" }, { node: "S1", front: "" }, { node: "S1", front: "n2" }, { node: "_direct", front: "" }, { node: "n1", front: "n2", blocked: true }], { S1: true, g1: true });
	eq("目标是普通节点时可以选前置", page.state(1), [true, "", false, false]);
	eq("目标是 Socks 服务时不提供前置", page.state(2), [false, "", false, false]);
	eq("已保存的前置照常显示，并提示会断开", page.state(3), [true, "n2", true, false]);
	eq("直连时不提供前置", page.state(4), [false, "", false, false]);
	page.select(1, "_node", "g1");
	eq("目标改为分组后不再提供前置", page.state(1), [false, "", false, false]);
	page.select(1, "_node", "n1");
	page.select(1, "_proxy_tag", "S1");
	eq("前置可以是 Socks 服务", page.state(1), [true, "S1", false, false]);
	page.select(1, "_node", "S1");
	eq("选了前置再改为不能接前置的目标时提示，不清掉前置", page.state(1), [true, "S1", true, false]);
	page.select(3, "_node", "n1");
	eq("目标改回普通节点后不再提示", page.state(3), [true, "n2", false, false]);
	page.select(3, "_node", "S1");
	page.select(3, "_proxy_tag", "");
	eq("关闭前置后不再提示，也不再提供前置", page.state(3), [false, "", false, false]);

	eq("显示已保存的规则被阻断的原因", page.state(5)[3], true);
	for (const [option, other, saved] of [["_node", "n3", "n1"], ["_proxy_tag", "", "n2"]]) {
		page.select(5, option, other);
		eq(`改动 ${option} 后不再显示`, page.state(5)[3], false);
		page.select(5, option, saved);
		eq("  改回来后照常显示", page.state(5)[3], true);
	}
}

// 组件更新页：NetPilot 的更新、强制更新和回退都要先确认，提交的是所选的版本；与组件更新不能同时进行
function update_page(info) {
	const elements = {}, gets = [], posts = [], installs = [], timers = [];
	function element(id, app) {
		const attributes = app ? { "data-update-app": app } : {};
		const item = { id, value: "", textContent: "", style: {}, children: [], hidden: false, disabled: false, focus() {},
			get firstChild() { return this.children[0]; }, appendChild(child) { this.children.push(child); },
			getAttribute: name => attributes[name] ?? null, setAttribute: (name, value) => { attributes[name] = value; } };
		if (id) elements[id] = item;
		return item;
	}
	const app = "passwall", check = element(app + "-check_btn", app), force = element("_" + app + "-force_btn", app);
	const yes = element("luci-confirm-yes", app), xray = element("_xray-check_btn", "xray");
	for (const id of [app + "-check_btn-detail", "_xray-check_btn-detail", "luci-confirm", "luci-confirm-text", "luci-releases", "luci-notes-box", "luci-notes"]) element(id);
	const list = element("luci-rollback");
	Object.defineProperty(list, "textContent", { set() { this.children = []; } });
	const rollback = () => list.children.map(li => li.children[1]).filter(Boolean);
	const clock = { now: 1000 };
	class XMLHttpRequest {
		open(method, url) { this.method = method; this.url = url; }
		setRequestHeader() {}
		send(body) { if (this.method === "POST") installs.push(Object.fromEntries(new URLSearchParams(body))); else this.onerror(); }
	}
	const env = { window: { setTimeout() {}, location: { reload() {} } }, XMLHttpRequest, encodeURIComponent, Date: { now: () => clock.now }, isFinite,
		setInterval: callback => timers.push(callback), clearInterval: id => { timers[id - 1] = null; },
		XHR: { get: (url, params, callback) => gets.push({ url, callback }) }, pwPost: (url, params, callback) => posts.push({ url, params, callback }),
		document: { getElementById: id => elements[id] || null, createElement: () => element(), querySelectorAll: () => [check, force, yes, xray, ...rollback()] } };
	vm.createContext(env);
	const text = fs.readFileSync(VIEW + "app_update/app_version.htm", "utf8");
	vm.runInContext(text.slice(text.indexOf("//<![CDATA["), text.indexOf("//]]>")).replace(/<%=api\.appname%>/g, app)
		.replace(/<%=api\.url\("(\w+)"\)%>/g, "/$1").replace(/<%:(.*?)%>/g, "$1").replace(/<%=.*?%>/g, ""), env);
	env.onBtnClick(check, app);
	gets.shift().callback({ status: 200 }, info);
	return { env, check, force, yes, xray, rollback, elements, gets, posts, installs, clock, tick: () => timers.forEach(callback => callback && callback()) };
}
{
	const release = (version, newer, need_xray) => ({ version, newer, need_xray, notes: "说明 " + version, date: "2027-01-01T00:00:00Z",
		packages: ["luci-app-passwall", "luci-i18n-passwall-zh-cn"].map(name => ({ package_name: name, size: 1024, browser_download_url: `https://example.com/${version}/${name}` })) });
	const info = (local, ...releases) => ({ code: 0, local_version: local, remote_version: releases[0].version, has_update: releases[0].newer, need_xray: releases[0].need_xray, packages: releases[0].packages, releases });
	// 依次完成两个安装包的下载，返回提交的安装请求
	const finish = page => {
		const urls = [];
		while (page.posts.length) { const post = page.posts.shift(); urls.push(post.params.url); post.callback({}, { code: 0 }); }
		const { version, force, packages } = page.installs[0] || {};
		return [version, force, packages && JSON.parse(packages).map(item => item.package_name).join(), urls.every(url => url.includes("/" + version + "/"))];
	};
	const names = "luci-app-passwall,luci-i18n-passwall-zh-cn";

	let page = update_page(info("2", release("3", true), release("2", false), release("1", false)));
	eq("有新版本时列出更新日志和可以回退的版本", [page.elements["luci-notes"].textContent, page.rollback().map(btn => btn.getAttribute("aria-label"))], ["说明 3", ["Roll back 1"]]);
	page.env.onBtnClick(page.check, "passwall");
	eq("确认前不下载", [page.posts.length, page.elements["luci-confirm"].hidden], [0, false]);
	page.env.cancelInstall();
	page.env.confirmInstall();
	eq("取消后不下载", [page.posts.length, page.elements["luci-confirm"].hidden], [0, true]);
	page.env.onBtnClick(page.check, "passwall");
	page.env.confirmInstall();
	eq("更新到最新版本", finish(page), ["3", "0", names, true]);

	page = update_page(info("2", release("3", true), release("2", false), release("1", false)));
	page.rollback()[0].onclick();
	page.env.confirmInstall();
	eq("安装期间其他更新都停用", [page.check, page.xray, page.rollback()[0]].map(btn => btn.disabled), [true, true, true]);
	eq("回退提交的是所选的旧版本", finish(page), ["1", "0", names, true]);
	page.clock.now += 5 * 60 * 1000 + 1;
	page.tick();
	eq("一直没有结果时结束等待，要重新检查", [page.elements["passwall-check_btn-detail"].textContent, page.check.value, page.check.disabled, page.elements["luci-releases"].hidden],
		["No result after 5 minutes. Refresh the page to check the version.", "Retry", false, true]);

	page = update_page(info("3", release("3", false), release("1", false)));
	eq("已是最新版本时可以强制更新", [page.check.disabled, page.force.style.display], [true, "inline"]);
	page.env.askInstall(page.force, page.env.appInfoList.passwall.releases[0], true);
	page.env.confirmInstall();
	eq("强制更新重装同一版本", finish(page), ["3", "1", names, true]);

	page = update_page(info("3", release("3", false), release("1", false)));
	page.rollback()[0].onclick();
	page.env.confirmInstall();
	finish(page);
	page.clock.now += 5 * 60 * 1000 + 1;
	page.tick();
	eq("回退失败后收起强制更新", page.force.style.display, "none");

	page = update_page(info("2", release("4", true, "27.1.1"), release("3", true), release("1", false)));
	eq("最新版本要求更新 Xray 时，其他版本仍可选择", [page.check.value, page.rollback().map(btn => btn.value + btn.disabled)], ["Retry", ["Update nowfalse", "Roll backfalse"]]);
	page.rollback()[1].onclick();
	page.env.confirmInstall();
	eq("  并且可以安装", finish(page), ["1", "0", names, true]);

	page = update_page(info("2", release("3", true), release("1", false)));
	page.rollback()[0].onclick();
	page.env.checkUpdate(page.xray, "xray");
	page.gets.shift().callback({}, { code: 0, has_update: true, data: { browser_download_url: "https://example.com/xray", size: 1 } });
	page.env.doUpdate(page.xray, "xray");
	page.env.confirmInstall();
	eq("组件更新期间不能更新或回退 NetPilot", [page.check.disabled, page.yes.disabled, page.rollback()[0].disabled, page.posts.map(post => post.url)], [true, true, true, ["/update_xray"]]);
}

console.log(`page_test: ${total} 项，失败 ${failed}`);
process.exit(failed ? 1 : 0);
