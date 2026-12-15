
(function(){
  "use strict";
  function setup() {
    var header=document.getElementById("header-wrapper");
    if(!header)return;
    var groups=Array.from(header.querySelectorAll(".elite-nav-group")).map(function(group){
      var button=group.querySelector(".elite-nav-trigger");
      var panel=group.querySelector(".elite-nav-panel");
      var desktop=!!group.closest(".elite-nav-desktop");
      if(desktop)document.body.appendChild(panel);
      return {group:group,button:button,panel:panel,desktop:desktop};
    });
    var mobileContainer=document.getElementById("elite-mobile-nav-container");
    var mobileToggle=document.querySelector("#mobile-menu-toggle button");
    function closeGroups(except) {
      groups.forEach(function(group){
        if(group===except)return;
        var button=group.button;
        var panel=group.panel;
        button.setAttribute("aria-expanded","false");
        button.setAttribute("data-state","closed");
        panel.hidden=true;
      });
    }
    groups.forEach(function(group){
      var button=group.button;
      var panel=group.panel;
      button.addEventListener("click",function(){
        var opening=button.getAttribute("aria-expanded")!=="true";
        closeGroups();
        button.setAttribute("aria-expanded",String(opening));
        button.setAttribute("data-state",opening?"open":"closed");
        panel.hidden=!opening;
        if(opening && group.desktop){
          var bottom=button.getBoundingClientRect().bottom;
          panel.style.setProperty("--elite-nav-top",Math.max(50,bottom+8)+"px");
        }
      });
      panel.addEventListener("click",function(event){
        if(event.target.closest("[data-locked-entry]")){
          event.preventDefault();
          event.stopPropagation();
        }
      });
    });
    function closeMobile() {
      if(mobileContainer)mobileContainer.hidden=true;
      if(mobileToggle){
        mobileToggle.setAttribute("aria-expanded","false");
        mobileToggle.setAttribute("data-expanded","false");
        mobileToggle.setAttribute("aria-label","Abrir menu");
      }
      closeGroups();
    }
    if(mobileToggle&&mobileContainer){
      mobileToggle.addEventListener("click",function(){
        var shouldOpen=mobileContainer.hidden;
        closeGroups();
        mobileContainer.hidden=!shouldOpen;
        mobileToggle.setAttribute("aria-expanded",String(shouldOpen));
        mobileToggle.setAttribute("data-expanded",String(shouldOpen));
        mobileToggle.setAttribute("aria-label",shouldOpen?"Fechar menu":"Abrir menu");
      });
    }
    document.addEventListener("click",function(event){
      if(event.target.closest&&event.target.closest(".elite-nav-panel"))return;
      if(!header.contains(event.target))closeMobile();
      else if(!event.target.closest(".elite-nav-group")&&!event.target.closest("#mobile-menu-toggle"))closeGroups();
    });
    document.addEventListener("keydown",function(event){
      if(event.key==="Escape"){
        var hadOpen=groups.some(function(group){return group.button.getAttribute("aria-expanded")==="true";})||(mobileContainer&&!mobileContainer.hidden);
        if(hadOpen){
          var active=document.activeElement;
          closeMobile();
          if(active&&active.closest&&active.closest(".elite-nav-group")){
            active.closest(".elite-nav-group").querySelector(".elite-nav-trigger").focus();
          }
        }
      }
    });
    window.addEventListener("resize",function(){
      if(window.innerWidth>1150)closeMobile();
    });
  }
  if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",setup,{once:true});
  else setup();
})();


(function(){
 "use strict";
 var header=document.getElementById("header-wrapper");
 if(!header)return;
 var scrolled=false;
 function update(){
   var value=(window.scrollY||window.pageYOffset||document.documentElement.scrollTop||0)>2;
   if(value!==scrolled){
     scrolled=value;
     header.classList.toggle("hasScrolled",value);
     header.setAttribute("data-scrolled",value?"true":"false");
   }
 }
 update();
 window.addEventListener("scroll",update,{passive:true});
 window.addEventListener("pageshow",update);
 document.addEventListener("click",function(event){
   var el=event.target instanceof Element ? event.target.closest('a[data-elite-placeholder]') : null;
   if(el) event.preventDefault();
 },true);
 document.addEventListener("auxclick",function(event){
   var el=event.target instanceof Element ? event.target.closest('a[data-elite-placeholder]') : null;
   if(el) event.preventDefault();
 },true);
})();
