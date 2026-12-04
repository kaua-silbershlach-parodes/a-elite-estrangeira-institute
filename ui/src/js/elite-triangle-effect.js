
(function(){
  "use strict";
  var root=document.documentElement;
  /* The static page has no /api/navigation settings. Preserve the enabled
     animation instead of allowing an absent setting to switch it off. */
  function preserve() {
    if(root.getAttribute("data-triangle-effect")==="off") {
      root.setAttribute("data-triangle-effect","on");
    }
  }
  var observer=new MutationObserver(preserve);
  observer.observe(root,{attributes:true,attributeFilter:["data-triangle-effect"]});
  preserve();
})();
