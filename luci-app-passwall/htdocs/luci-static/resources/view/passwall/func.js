function arraysEqual(a, b) {
	if (a === b) return true;
	if (a == null || b == null) return false;
	if (a.length !== b.length) return false;
	for (let i = 0; i < a.length; i++) {
		if (a[i] !== b[i]) return false;
	}
	return true;
}

function isBase64(str) {
	const base64Regex = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=|[A-Za-z0-9+/]{4})$/;
	return base64Regex.test(str);
}

function decodeIfBase64(str) {
	try {
		let s = str.replace(/-/g, '+').replace(/_/g, '/');
		while (s.length % 4) s += '=';
		const decoded = decodeURIComponent(
			atob(s).split('').map(c =>
				'%' + c.charCodeAt(0).toString(16).padStart(2, '0')
			).join('')
		);
		if (btoa(unescape(encodeURIComponent(decoded))).replace(/=+$/, '') === s.replace(/=+$/, '')) {
			return decoded;
		}
	} catch (e) {}
	return str;
}

function isUUID(str) {
	const uuidRegex = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
	return uuidRegex.test(str);
}

function waitForElement(selector, callback) {
	const el = document.querySelector(selector);
	if (el) return callback(el);
	const observer = new MutationObserver(() => {
		const el = document.querySelector(selector);
		if (el) {
			observer.disconnect();
			callback(el);
		}
	});
	observer.observe(document.body, { childList: true, subtree: true });
}

function waitForElementId(id, callback) {
	waitForElement("#" + CSS.escape(id), callback);
	//waitForElement('[id="' + id + '"]', callback);
}

function get_current_url() {
	return window.location.origin + window.location.pathname;
}

// 节点名、分组名等写进 HTML 前都要转义，订阅里的名称可能带有标签和引号
function pwEscape(value) {
	return String(value == null ? "" : value).replace(/[&<>"']/g, c => "&#" + c.charCodeAt(0) + ";");
}

// 用 data 填写页面模板里的 {{名称}}，内容会转义；以 _html 结尾的已经是 HTML，原样写入。
// 一次替换完，名称里带有 {{id}} 这样的文字也不会再被替换。
function pwFill(id, data) {
	return document.getElementById(id).innerHTML.replace(/\{\{(\w+)\}\}/g, (all, name) => name.endsWith("_html") ? data[name] : pwEscape(data[name]));
}

// 摆放节点选择面板：优先放在控件下面，放不下时放到上面；两边都不够时缩短面板，左右也不超出屏幕
function pwPlacePanel(panel, display, maxHeight, minWidth) {
	const GAP = 2;
	const rect = display.getBoundingClientRect();
	const list = panel.querySelector('[id$=".list"]');
	// 网页比屏幕宽时，手机会缩小显示，innerHeight 随之变大，所以取较小的
	const viewWidth = document.documentElement.clientWidth;
	const viewHeight = Math.min(window.innerHeight, document.documentElement.clientHeight);
	const roomWidth = viewWidth - GAP * 2;

	minWidth = Math.min(Math.max(rect.width, minWidth), roomWidth);
	panel.style.width = "max-content";
	panel.style.minWidth = minWidth + "px";
	panel.style.maxWidth = Math.max(minWidth, Math.min(viewWidth - rect.left - 12, roomWidth)) + "px";

	const fullHeight = Math.min(panel.offsetHeight - list.clientHeight + list.scrollHeight, maxHeight);
	const spaceBelow = viewHeight - rect.bottom - GAP * 2;
	const spaceAbove = rect.top - GAP * 2;
	const isUp = spaceBelow < fullHeight && spaceAbove > spaceBelow;
	// 屏幕太矮时宁可盖住控件，也要留出搜索框和几行候选
	maxHeight = Math.min(maxHeight, Math.max(isUp ? spaceAbove : spaceBelow, 160), viewHeight - GAP * 2);
	panel.style.maxHeight = maxHeight + "px";
	panel.style.minHeight = Math.min(100, maxHeight) + "px";

	const top = isUp ? rect.top - GAP - panel.offsetHeight : rect.bottom + GAP;
	panel.style.top = Math.max(GAP, Math.min(top, viewHeight - GAP - panel.offsetHeight)) + "px";
	panel.style.left = Math.max(GAP, Math.min(rect.left, viewWidth - GAP - panel.offsetWidth)) + "px";
}

// 会改动设置、删除文件或执行动作的接口只接受带 token 的 POST，pwToken 由页面给出。
// 旧版 LuCI 没有静态的 XHR.post()，实例的回调也没有解析好的 JSON，所以不用它。
function pwPost(url, params, callback) {
	const xhr = new XMLHttpRequest();
	xhr.open("POST", url, true);
	xhr.onloadend = function() {
		let json = null;
		try { json = JSON.parse(xhr.responseText); } catch (e) {}
		callback(xhr, json);
	};
	xhr.send(new URLSearchParams(Object.assign({ token: pwToken }, params)));
}

// 处理后会跳转的接口：像普通表单一样提交，由浏览器跟随跳转
function pwSubmit(url, params) {
	const form = document.createElement("form");
	const fields = Object.assign({ token: pwToken }, params);
	form.method = "post";
	form.action = url;
	form.style.display = "none";
	Object.keys(fields).forEach(name => {
		const input = document.createElement("input");
		input.type = "hidden";
		input.name = name;
		input.value = fields[name];
		form.appendChild(input);
	});
	document.body.appendChild(form);
	form.submit();
}

// 每次只传递决定控件布局的选择，避免把旧节点的规则组带到新节点。
function pwPreview(params) {
	const url = new URL(window.location.href);
	["node", "type", "protocol", "shunt_group"].forEach(key => url.searchParams.delete("pw_" + key));
	Object.keys(params).forEach(key => url.searchParams.set("pw_" + key, params[key]));
	window.location.replace(url.toString());
}

function getOption(config, section, opt) {
	let obj;
	const id = `cbid.${config}.${section}.${opt}`;
	obj = document.getElementsByName(id)[0] || document.getElementById(id);
	if (obj) {
		//lua luci combobox
		const combobox = document.getElementById('cbi.combobox.' + id);
		if (combobox) {
			obj.combobox = combobox;
		}
		return obj;
	} else {
		return null;
	}
}
