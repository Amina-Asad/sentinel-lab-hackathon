const toast=(message)=>{const el=document.getElementById("toast");if(!el)return;el.textContent=message;el.classList.add("show");clearTimeout(window.__toastTimer);window.__toastTimer=setTimeout(()=>el.classList.remove("show"),2600)};
window.addEventListener("pageshow",()=>window.scrollTo({top:0,left:0,behavior:"instant"}));
const mobileMenu=document.getElementById("mobileMenu");
const sidebar=document.getElementById("sidebar");
if(mobileMenu&&sidebar){mobileMenu.addEventListener("click",()=>{sidebar.classList.toggle("open");mobileMenu.classList.toggle("open")});}
async function runTest(id){
  const overlay=document.createElement("div");overlay.className="scan-progress show";overlay.innerHTML=`<div><strong>Running ${id}</strong><small>ANALYZING HTTP RESPONSE</small></div>`;document.body.appendChild(overlay);
  try{const response=await fetch(`/api/run/${id}`,{method:"POST"});const data=await response.json();overlay.remove();toast(`${id}: ${data.status.toUpperCase()} — ${data.verdict.replace("_"," ").toUpperCase()}`);setTimeout(()=>location.reload(),900)}catch(error){overlay.remove();toast("Test execution failed");}
}
document.querySelectorAll("[data-run-test]").forEach(button=>button.addEventListener("click",()=>runTest(button.dataset.runTest)));
document.querySelectorAll("[data-run-all]").forEach(button=>button.addEventListener("click",async()=>{
  const overlay=document.createElement("div");overlay.className="scan-progress show";overlay.innerHTML="<div><strong>Full assessment</strong><small>EXECUTING 5 CONTROLLED CHECKS</small></div>";document.body.appendChild(overlay);
  try{const response=await fetch("/api/run-all",{method:"POST"});await response.json();overlay.remove();toast("Full assessment complete");setTimeout(()=>location.reload(),900)}catch(error){overlay.remove();toast("Assessment execution failed")}
}));
