document.querySelectorAll("[data-password-toggle]").forEach((button)=>{
  button.addEventListener("click",()=>{
    const input=button.parentElement.querySelector("input");
    const show=input.type==="password";
    input.type=show?"text":"password";
    button.textContent=show?"Hide":"Show";
  });
});
