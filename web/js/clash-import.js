function routerConfig(apiFetch, method, filename) {
  const parentURL = document.referrer && new URL(document.referrer);
  if (window.parent === window || !parentURL || parentURL.hostname !== location.hostname ||
      parentURL.protocol !== location.protocol) {
    return apiFetch("/api/v1/openclash/" + method, { method: "POST", body: JSON.stringify({filename}) });
  }
  return new Promise((resolve, reject) => {
    const channel = new MessageChannel();
    const timeout = setTimeout(() => {
      channel.port1.close();
      reject(new Error("LuCI 读取超时，可上传或粘贴 YAML。"));
    }, 12000);
    channel.port1.onmessage = ({data}) => {
      clearTimeout(timeout);
      channel.port1.close();
      if (data.error) reject(new Error(data.error));
      else resolve(data.result);
    };
    window.parent.postMessage({channel: "daestudio.openclash", method, filename}, parentURL.origin, [channel.port2]);
  });
}

export function showClashImport({openModal,closeModal,apiFetch,commit,initialTab="router"}) {
  const fields = [["nodes","节点"],["subscriptions","订阅"],["rules","基础分流规则"]];
  openModal({
    title:"导入 OpenClash 配置",
    bodyHTML:`<div class="toolbar" role="tablist">
      <button class="btn" data-tab="router">本机 OpenClash 配置</button>
      <button class="btn" data-tab="upload">上传本地 YAML</button>
      <button class="btn" data-tab="paste">粘贴 YAML 文本</button></div>
      <select class="select" aria-label="本机配置" data-pane="router"></select>
      <input class="input" type="file" accept=".yaml,.yml" data-pane="upload" hidden>
      <textarea class="textarea mono" rows="7" aria-label="YAML 文本" data-pane="paste" hidden></textarea>
      <p role="status" data-status></p><pre data-skipped style="white-space:pre-wrap;max-height:180px;overflow:auto"></pre>
      <div class="toolbar">${fields.map(([key,label])=>`<label><input type="checkbox" data-kind="${key}" checked> ${label}</label>`).join("")}</div>
      <select class="select" data-mode><option value="merge">去重合并</option><option value="append">追加导入</option></select>`,
    footerHTML:`<button class="btn" data-cancel>取消</button><button class="btn" data-preview>解析预览</button><button class="btn btn-primary" data-confirm disabled>确认导入</button>`,
    onMount(box){
      const find=s=>box.querySelector(s), status=find("[data-status]"), confirm=find("[data-confirm]");
      let active, sequence=0, preview=null, converter;
      const invalidate=()=>{sequence++;preview=null;confirm.disabled=true;status.textContent="";find("[data-skipped]").textContent="";};
      async function tab(name){
        active=name;invalidate();const seq=sequence;
        for(const pane of box.querySelectorAll("[data-pane]"))pane.hidden=pane.dataset.pane!==name;
        for(const button of box.querySelectorAll("[data-tab]"))button.setAttribute("aria-selected",String(button.dataset.tab===name));
        if(name!=="router")return;
        const select=find("select[data-pane]");select.replaceChildren();
        try{
          const res=await routerConfig(apiFetch,"list_openclash_configs");
          if(seq!==sequence)return;
          for(const f of res.files)select.add(new Option(f.name,f.name));
          if(!res.files.length)status.textContent="未找到本机 OpenClash 配置，可上传或粘贴 YAML。";
        }catch(e){if(seq===sequence)status.textContent=e.message;}
      }
      for(const b of box.querySelectorAll("[data-tab]"))b.onclick=()=>tab(b.dataset.tab);
      for(const el of box.querySelectorAll("[data-pane]"))el.oninput=invalidate;
      find("[data-cancel]").onclick=closeModal;
      find("[data-preview]").onclick=async()=>{
        invalidate();const seq=sequence;
        try{
          let text;
          if(active==="router"){
            const filename=find("select[data-pane]").value;
            if(!filename)throw Error("请选择配置文件");
            text=(await routerConfig(apiFetch,"read_openclash_config",filename)).content;
          }else if(active==="upload"){
            const file=find("[type=file]").files[0];if(!file || file.size>4*1024*1024)throw Error("请选择 4 MiB 以内的 YAML 文件");
            text=await new Promise((resolve,reject)=>{const reader=new FileReader();reader.onload=()=>resolve(reader.result);reader.onerror=()=>reject(Error("读取文件失败"));reader.readAsText(file);});
          }else text=find("textarea").value;
          converter=await import("/daestudio-assets/clash_converter.js");
          if(seq!==sequence)return;
          preview=converter.convertClash(text);
          status.textContent=fields.map(([k,label])=>label+" "+preview[k].length).join(" · ")+" · 跳过 "+preview.skipped.length;
          find("[data-skipped]").textContent=preview.skipped.join("\n");
          confirm.disabled=!fields.some(([k])=>preview[k].length);
        }catch(e){if(seq===sequence)status.textContent="解析失败："+e.message;}
      };
      confirm.onclick=()=>{
        if(!preview)return;
        const chosen=Object.fromEntries(fields.map(([k])=>[k,find('[data-kind="'+k+'"]').checked]));
        if(!fields.some(([k])=>chosen[k] && preview[k].length)){status.textContent="请选择有可导入条目的类别";return;}
        try{commit(state=>converter.importPreview(state,preview,chosen,find("[data-mode]").value==="merge"));closeModal();}
        catch(e){status.textContent=e.message;}
      };
      tab(initialTab);
    }
  });
}
