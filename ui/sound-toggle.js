(function () {
"use strict";
var button=document.querySelector("[data-elite-sound-toggle]");
if(!button)return;
var hoverVideo=button.querySelector(".elite-sound-hover");
var activeVideo=button.querySelector(".elite-sound-active");
var reducedMotion=window.matchMedia("(prefers-reduced-motion: reduce)");
function enabled(){return window.AEliteSound?window.AEliteSound.enabled():false;}
function startVideo(video){
 if(!video||reducedMotion.matches)return;
 var promise=video.play();
 if(promise && promise.catch)promise.catch(function(){});
}
function stopVideo(video){if(video){video.pause();video.currentTime=0;}}
function render(){
 var on=!!enabled();
 button.dataset.sound=on?"on":"off";
 button.setAttribute("aria-pressed",String(on));
 button.setAttribute("aria-label",on?"Disable sound":"Enable sound");
 if(on){stopVideo(hoverVideo);startVideo(activeVideo);}
 else {stopVideo(activeVideo);if(button.matches(":hover,:focus-visible"))startVideo(hoverVideo);else stopVideo(hoverVideo);}
}
button.addEventListener("click",function(event){
 if(!window.AEliteSound)return;
 window.AEliteSound.setEnabled(!window.AEliteSound.enabled(),event);
 render();
});
button.addEventListener("pointerenter",function(){if(!enabled())startVideo(hoverVideo);});
button.addEventListener("pointerleave",function(){stopVideo(hoverVideo);});
button.addEventListener("focus",function(){if(!enabled())startVideo(hoverVideo);});
button.addEventListener("blur",function(){stopVideo(hoverVideo);});
window.addEventListener("aelite:soundchange",render);
render();
window.addEventListener("load",render,{once:true});
})();