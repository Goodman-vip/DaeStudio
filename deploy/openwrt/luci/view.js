'use strict';
'require view';
'require rpc';

var listConfigs = rpc.declare({ object: 'luci.daestudio', method: 'list_openclash_configs' });
var readConfig = rpc.declare({ object: 'luci.daestudio', method: 'read_openclash_config', params: ['filename'] });

return view.extend({
	render: function() {
		var panelUrl = 'http://' + window.location.hostname + ':2023';
		var isHttps = window.location.protocol === 'https:';
		var frame = isHttps ? null : E('iframe', {
					'src': panelUrl,
					'style': 'width:100%;flex:1;border:1px solid rgba(148,163,184,0.22);border-radius:12px;background:#090d16;',
					'allow': 'clipboard-write'
				});
		if (this.bridge) window.removeEventListener('message', this.bridge);
		if (frame) {
			this.bridge = function(event) {
				if (!frame.isConnected || event.source !== frame.contentWindow ||
				    event.origin !== panelUrl || !['daestudio.openclash','daestudio.core'].includes(event.data?.channel)) return;
				var port = event.ports[0];
				if (!port) return;
				var task;
				if (event.data.channel === 'daestudio.core' && event.data.method === 'upload') {
                    var file = event.data.file;
                    if (!(file instanceof Blob) || file.size > 96 * 1024 * 1024) { port.postMessage({error:'文件无效或过大'}); port.close(); return; }
                    var data = new FormData();
                    data.append('sessionid', L.env.sessionid);
                    data.append('filename', '/tmp/daestudio_upload');
                    data.append('filemode', '0600');
                    data.append('filedata', file);
                    task = fetch(L.env.cgi_base + '/cgi-upload', {method:'POST', body:data}).then(function(response) {
                        if (!response.ok) throw new Error('cgi-io HTTP ' + response.status);
                        return response.json();
                    }).then(function(result){
                        if (result.failure || !/^[a-f0-9]{64}$/.test(result.sha256sum) || result.size !== file.size)
                            throw new Error(result.message || '上传校验失败');
                        return {sha256sum:result.sha256sum};
                    });
                } else if (event.data.method === 'list_openclash_configs') task = listConfigs();
				else if (event.data.method === 'read_openclash_config') task = readConfig(event.data.filename);
				else return;
				task.then(result => port.postMessage({result}), err => port.postMessage({error: String(err.message || err)}))
				    .finally(() => port.close());
			};
			window.addEventListener('message', this.bridge);
		}
		return E('div', { 'style': 'display:flex;flex-direction:column;gap:10px;height:calc(100vh - 110px);min-height:680px;' }, [
			E('div', { 'style': 'display:flex;align-items:center;justify-content:space-between;padding:8px 14px;background:#121a2b;color:#f1f5f9;border-radius:10px;' }, [
				E('div', { 'style': 'font-weight:600;font-size:14px;' }, '⚡ DaeStudio (daed-next) · 高性能 eBPF 透明代理可视化控制中心'),
				E('a', {
					'href': panelUrl,
					'target': '_blank',
					'rel': 'noopener noreferrer',
					'class': 'cbi-button cbi-button-action',
					'style': 'text-decoration:none;'
				}, '↗ 全屏独立打开面板 (:2023)')
			]),
			isHttps
				? E('div', { 'style': 'padding:32px;border:1px solid rgba(148,163,184,0.22);border-radius:12px;background:#090d16;color:#cbd5e1;text-align:center;' }, [
					E('p', { 'style': 'margin:0 0 14px;font-size:15px;' }, '当前 LuCI 使用 HTTPS 访问，浏览器安全策略限制内嵌 HTTP (:2023) 子页面。请点击下方按钮在新标签页独立打开 DaeStudio 面板：'),
					E('a', { 'href': panelUrl, 'target': '_blank', 'rel': 'noopener noreferrer', 'class': 'cbi-button cbi-button-apply', 'style': 'text-decoration:none;' }, '立即打开 DaeStudio (' + panelUrl + ')')
				])
				: frame
		]);
	},
	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
