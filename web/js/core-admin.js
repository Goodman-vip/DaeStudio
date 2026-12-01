// LuCI owns the upload session. Keep its SID in the parent frame.
async function uploadThroughLuCI(file) {
  const parentURL = document.referrer && new URL(document.referrer);
  if (window.parent === window || !parentURL || parentURL.hostname !== location.hostname ||
      parentURL.protocol !== location.protocol) throw new Error("请从 LuCI 内嵌面板上传内核");
  return new Promise((resolve, reject) => {
    const channel = new MessageChannel();
    const timer = setTimeout(() => { channel.port1.close(); reject(new Error("等待上传超时")); }, 125000);
    channel.port1.onmessage = ({data}) => {
      clearTimeout(timer);
      channel.port1.close();
      if (data.error) reject(new Error(data.error));
      else resolve(data.result);
    };
    window.parent.postMessage({channel:"daestudio.core", method:"upload", file},parentURL.origin,[channel.port2]);
  });
}

export function bindCoreAdmin(root, {apiFetch, store, toast, loadBootstrap}) {
  const section = root.querySelector("#core-admin");
  section.onsubmit = async event => {
    event.preventDefault();
    const action = event.submitter?.value;
    if (!action || section.busy) return;
    if (store.dirty) return toast("请先保存配置修改", "error");
    if (!store.state.auth?.enabled) return toast("请先启用面板登录鉴权","error");
    const file = section.elements.archive.files[0];
    if (action === "upload" && (!file || !file.size || file.size > 96*1024*1024))
      return toast("请选择 96 MiB 以内的 dae ZIP 或 Linux 可执行文件","error");
    if (action === "uninstall" && !window.confirm("停止 dae 并删除内核及 Geo 数据库？面板、节点与个人配置将保留。")) return;
    if (action === "upload" && !window.confirm("安装所选可信内核？安装过程将执行该文件，并重启正在运行的 dae。")) return;
    section.busy = true;
    const controls = [...section.querySelectorAll("button")];
    controls.forEach(b=>b.disabled=true);
    const status = section.querySelector("output");
    try {
      status.textContent = action==="upload" ? "正在上传内核…" : "正在处理…";
      let path="/api/v1/core/admin", body={action};
      if (action==="upload") {
        const result=await uploadThroughLuCI(file);
        status.textContent="正在校验并安装…";
        body.digest=result.sha256sum;
      } else if (action==="online") {
        path="/api/v1/core/update";
        body={version:"latest",mirror:section.elements.mirror.value.trim(),proxy:section.elements.proxy.value.trim()};
      }
      const result=await apiFetch(path,{method:"POST",timeoutMs:310000,body:JSON.stringify(body)});
      if (!result.ok) throw new Error(result.error || "操作失败");
      toast(action==="uninstall"?"内核和分流数据库已卸载":"内核安装完成","success");
      await loadBootstrap();
    } catch(error) {
      status.textContent=error.message;
      toast(error.message,"error");
    } finally {
      section.busy=false;
      controls.forEach(b=>b.disabled=false);
    }
  };
}
