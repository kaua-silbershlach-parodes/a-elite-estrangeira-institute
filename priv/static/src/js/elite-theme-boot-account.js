
(function(){
"use strict";
var root=document.documentElement;
var media=window.matchMedia?window.matchMedia("(prefers-color-scheme: dark)"):null;
var key="elite-academy-theme";
function readPref(){try {var saved=localStorage.getItem(key);return ["light","dark","system"].includes(saved)?saved:"light"}catch(e){return "light"}}
function apply(){
  var p=readPref(),dark=p==="dark"||(p==="system"&&media&&media.matches);
  root.setAttribute("data-theme",dark?"dark":"light");
  root.style.colorScheme=dark?"dark":"light";
}
apply();
window.addEventListener("storage",function(e){if(e.key===key)apply()});
if(media&&media.addEventListener)media.addEventListener("change",apply);
document.addEventListener("DOMContentLoaded",function(){
try{if(location.pathname==="/login.html")history.replaceState(history.state,"","/login"+location.search+location.hash);else if(location.pathname==="/signup.html")history.replaceState(history.state,"","/signup"+location.search+location.hash)}catch(e){}
});
})();
