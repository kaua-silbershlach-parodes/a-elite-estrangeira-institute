
(function(){
"use strict";
var root=document.documentElement, media=window.matchMedia&&window.matchMedia("(prefers-color-scheme: dark)");
var preference="light";
try {var saved=localStorage.getItem("elite-academy-theme");if(["light","dark","system"].indexOf(saved)!==-1)preference=saved;}catch(_){}
function apply(){
var dark=preference==="dark"||(preference==="system"&&media&&media.matches);
root.classList.toggle("dark-theme",!!dark);root.classList.toggle("light-theme",!dark);
root.style.colorScheme=dark?"dark":"light";root.style.backgroundColor=dark?"#000":"#fff";
}
apply();
try{window.history.replaceState(window.history.state,"","/");}catch(_){}
if(media){if(media.addEventListener)media.addEventListener("change",apply);else if(media.addListener)media.addListener(apply);}
})();
