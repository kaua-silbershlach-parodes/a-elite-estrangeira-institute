#!/usr/bin/env python3
"""CDP client for the Elite exe WebView. Runs on Windows.

Usage: cdp.py targets|eval <js>|click <selector>|screenshot <path>|text <selector>
Port from ELITE_CDP_PORT, default 9222, loopback only.
"""
import json
import os
import sys
import urllib.request

import websocket

PORT = os.environ.get("ELITE_CDP_PORT", "9222")

def targets():
    with urllib.request.urlopen(f"http://127.0.0.1:{PORT}/json", timeout=10) as r:
        return json.load(r)

def page_ws():
    for target in targets():
        if target.get("type") == "page" and target.get("webSocketDebuggerUrl"):
            return target["webSocketDebuggerUrl"]
    raise SystemExit("no page target")

class Cdp:
    def __init__(self):
        self.ws = websocket.create_connection(page_ws(), timeout=30)
        self.next_id = 0
    def call(self, method, params=None):
        self.next_id += 1
        mid = self.next_id
        self.ws.send(json.dumps({"id": mid, "method": method, "params": params or {}}))
        while True:
            message = json.loads(self.ws.recv())
            if message.get("id") == mid:
                return message
    def evaluate(self, expression):
        result = self.call("Runtime.evaluate", {
            "expression": expression, "returnByValue": True, "awaitPromise": True})
        return result.get("result", {}).get("result", {}).get("value")

def main():
    command = sys.argv[1] if len(sys.argv) > 1 else "targets"
    if command == "targets":
        print(json.dumps(targets()))
        return
    cdp = Cdp()
    if command == "eval":
        print(json.dumps(cdp.evaluate(sys.argv[2])))
    elif command == "eval64":
        import base64
        print(json.dumps(cdp.evaluate(base64.b64decode(sys.argv[2]).decode())))
    elif command == "click":
        selector = json.dumps(sys.argv[2])
        print(json.dumps(cdp.evaluate(
            f"(()=>{{const el=document.querySelector({selector});"
            f"if(!el)return 'not found';el.click();return 'clicked'}})()")))
    elif command == "text":
        selector = json.dumps(sys.argv[2])
        print(json.dumps(cdp.evaluate(
            f"(()=>{{const el=document.querySelector({selector});"
            f"return el?el.innerText:null}})()")))
    elif command == "resize":
        width, height = (int(x) for x in sys.argv[2].split("x"))
        print(json.dumps(cdp.call("Emulation.setDeviceMetricsOverride", {
            "width": width, "height": height, "deviceScaleFactor": 1, "mobile": False})))
    elif command == "avatar_test":
        import time
        cdp.call("Emulation.setDeviceMetricsOverride", {
            "width": 1400, "height": 900, "deviceScaleFactor": 1, "mobile": False})
        time.sleep(1)
        print("before", cdp.evaluate(
            "innerWidth+' slot='+getComputedStyle(document.querySelector('.header-profile-slot')).display"))
        center = cdp.evaluate(
            "(()=>{const r=document.querySelector('[data-geist-menu-button]')"
            ".getBoundingClientRect();return [r.x+r.width/2,r.y+r.height/2]})()")
        print("center", center)
        for event_type in ("mouseMoved", "mousePressed", "mouseReleased"):
            cdp.call("Input.dispatchMouseEvent", {
                "type": event_type, "x": center[0], "y": center[1],
                "button": "left", "clickCount": 1})
        time.sleep(2)
        print("sign", cdp.evaluate(
            "(()=>{const els=[...document.querySelectorAll('*')]"
            ".filter(e=>e.children.length===0&&e.textContent.trim()==='Sign in');"
            "return els.map(e=>{let p=e;const chain=[];"
            "for(let i=0;i<5&&p;i++){chain.push(p.tagName+'.'+(p.className||'')"
            ".toString().slice(0,60)+' #'+(p.id||''));p=p.parentElement}"
            "return chain.join(' < ')}).join(' | ')})()"))
        print("after", cdp.evaluate(
            "(()=>{const m=document.querySelector('#elite-lang-menu');"
            "const c=document.querySelector('#elite-lang-card');"
            "const r=e=>{const b=e.getBoundingClientRect();"
            "return [b.x,b.y,b.width,b.height].join(',')};"
            "return 'display='+getComputedStyle(m).display+' menu='+r(m)+' card='+r(c)})()"))
        result = cdp.call("Page.captureScreenshot", {"format": "png"})
        import base64
        with open(r"D:\illuminati-mcp\exe-avatar.png", "wb") as f:
            f.write(base64.b64decode(result["result"]["data"]))
        print("screenshot saved")
    elif command == "screenshot":
        result = cdp.call("Page.captureScreenshot", {"format": "png"})
        data = result["result"]["data"]
        import base64
        with open(sys.argv[2], "wb") as f:
            f.write(base64.b64decode(data))
        print(json.dumps({"saved": sys.argv[2]}))

    elif command == "query":
        selector = json.dumps(sys.argv[2])
        print(json.dumps(cdp.evaluate(
            f"(()=>{{const e=document.querySelector({selector});if(!e)return null;"
            "const r=e.getBoundingClientRect();const s=getComputedStyle(e);"
            "return {tag:e.tagName,id:e.id,class:e.className.toString().slice(0,120),"
            "text:e.innerText?e.innerText.slice(0,200):'',"
            "rect:[r.x,r.y,r.width,r.height],display:s.display,"
            "visibility:s.visibility,opacity:s.opacity,"
            "attrs:Object.fromEntries([...e.attributes].map(a=>[a.name,a.value.slice(0,120)]))}}})()")))
    elif command == "mouse_click":
        selector = json.dumps(sys.argv[2])
        center = cdp.evaluate(
            f"(()=>{{const e=document.querySelector({selector});if(!e)return null;"
            "const r=e.getBoundingClientRect();return [r.x+r.width/2,r.y+r.height/2]})()")
        if not center:
            print(json.dumps({"error": "not found"}))
        else:
            for event_type in ("mouseMoved", "mousePressed", "mouseReleased"):
                cdp.call("Input.dispatchMouseEvent", {
                    "type": event_type, "x": center[0], "y": center[1],
                    "button": "left", "clickCount": 1})
            print(json.dumps({"clicked": center}))
    elif command == "wait_for":
        import time
        selector = json.dumps(sys.argv[2])
        deadline = time.time() + 10
        found = False
        while time.time() < deadline:
            found = bool(cdp.evaluate(f"!!document.querySelector({selector})"))
            if found:
                break
            time.sleep(0.25)
        print(json.dumps({"found": found}))
    elif command == "console":
        cdp.call("Runtime.enable")
        cdp.call("Log.enable")
        print(json.dumps(cdp.evaluate(
            "(()=>{return window.__eliteConsole||'no buffer'})()")))

    elif command == "avatar_test2":
        import time
        cdp.call("Emulation.setDeviceMetricsOverride", {
            "width": 1400, "height": 900, "deviceScaleFactor": 1, "mobile": False})
        time.sleep(1)
        def query(selector):
            return cdp.evaluate(
                "(()=>{const e=document.querySelector(" + json.dumps(selector) + ");"
                "if(!e)return null;const r=e.getBoundingClientRect();"
                "return {rect:[r.x,r.y,r.width,r.height],"
                "display:getComputedStyle(e).display,"
                "state:e.getAttribute('data-state'),"
                "text:e.innerText?e.innerText.slice(0,120):''}})()")
        print("avatar", query("[data-geist-menu-button]"))
        print("menu_before", query("#profile-menu"))
        print("lang_before", query("#elite-lang-menu"))
        center = cdp.evaluate(
            "(()=>{const r=document.querySelector('[data-geist-menu-button]')"
            ".getBoundingClientRect();return [r.x+r.width/2,r.y+r.height/2]})()")
        for event_type in ("mouseMoved", "mousePressed", "mouseReleased"):
            cdp.call("Input.dispatchMouseEvent", {
                "type": event_type, "x": center[0], "y": center[1],
                "button": "left", "clickCount": 1})
            time.sleep(0.2)
        time.sleep(1.5)
        print("menu_after_mouse", query("#profile-menu"))
        print("menu_attrs", cdp.evaluate(
            "(()=>{const e=document.querySelector('#profile-menu');"
            "return e?Object.fromEntries([...e.attributes].map(a=>[a.name,a.value])):null})()"))
        print("menu_parent", cdp.evaluate(
            "(()=>{const e=document.querySelector('#profile-menu');"
            "const p=e&&e.parentElement;return p?{tag:p.tagName,id:p.id,"
            "class:p.className.toString().slice(0,100),"
            "attrs:Object.fromEntries([...p.attributes].map(a=>[a.name,a.value]))}:null})()"))
        print("lang_after_mouse", query("#elite-lang-menu"))
        print("card_after_mouse", query("#elite-lang-card"))
        center = cdp.evaluate(
            "(()=>{const r=document.querySelector('#elite-lang-card button')"
            ".getBoundingClientRect();return [r.x+r.width/2,r.y+r.height/2]})()")
        for event_type in ("mouseMoved", "mousePressed", "mouseReleased"):
            cdp.call("Input.dispatchMouseEvent", {
                "type": event_type, "x": center[0], "y": center[1],
                "button": "left", "clickCount": 1})
            time.sleep(0.2)
        time.sleep(1.5)
        print("lang_list_after_click", query("#elite-lang-card ul"))
        print("menu_still_open", query("#profile-menu"))
        cdp.evaluate("document.querySelector('[data-geist-menu-button]').click()")
        time.sleep(1.5)
        print("menu_after_elclick", query("#profile-menu"))
        print("lang_after_elclick", query("#elite-lang-menu"))

    elif command == "products_tour":
        import time
        time.sleep(1)
        def mouse(x, y):
            cdp.call("Input.dispatchMouseEvent", {
                "type": "mouseMoved", "x": x, "y": y, "button": "none"})
        products = cdp.evaluate(
            "(()=>{const e=[...document.querySelectorAll('header button,header a')]"
            ".find(e=>e.innerText.trim()==='Products');"
            "if(!e)return null;const r=e.getBoundingClientRect();"
            "return [r.x+r.width/2,r.y+r.height/2]})()")
        print("products_button", products, flush=True)
        if products:
            for step in range(11):
                mouse(products[0] * step / 10, products[1])
                time.sleep(0.1)
            time.sleep(2)
            print("panel", cdp.evaluate(
                "(()=>{const a=[...document.querySelectorAll('header a')]"
                ".find(a=>a.innerText.includes('Illuminati DwB'));"
                "let e=a;const chain=[];for(let i=0;i<6&&e;i++){"
                "const s=getComputedStyle(e);chain.push(e.tagName+' op='+s.opacity"
                "+' vis='+s.visibility+' pe='+s.pointerEvents);e=e.parentElement}"
                "return chain})()"), flush=True)
        items = cdp.evaluate(
            "(()=>{const links=[...document.querySelectorAll('a')]"
            ".filter(a=>{const r=a.getBoundingClientRect();"
            "return r.width>0&&r.y>40&&r.y<700&&a.innerText.trim()});"
            "return links.slice(0,40).map(a=>{const r=a.getBoundingClientRect();"
            "return {text:a.innerText.trim().slice(0,60),"
            "x:r.x+r.width/2,y:r.y+r.height/2}})})()")
        print("visible_links", len(items or []), flush=True)
        for item in (items or [])[:15]:
            print("hover", item["text"], flush=True)
            mouse(item["x"], item["y"])
            time.sleep(1.8)
        print("tour_done", flush=True)

    elif command == "products_tour_os":
        import time
        items = cdp.evaluate(
            "(()=>{const panel=document.querySelector('.navigation-menu_content__VYOa5');"
            "const links=[...panel.querySelectorAll('a')];"
            "return links.slice(0,15).map(a=>{const r=a.getBoundingClientRect();"
            "return {text:a.innerText.trim().split('\\n')[0],"
            "x:r.x+r.width/2,y:r.y+r.height/2}})})()")
        print("items", len(items or []), flush=True)
        import subprocess
        for item in items or []:
            x, y = int(item["x"]), int(item["y"]) + 23
            subprocess.run(["python", "-c",
                f"import ctypes;ctypes.windll.user32.SetCursorPos({x},{y})"])
            time.sleep(1.8)
            hovered = cdp.evaluate(
                "(()=>{const e=document.querySelector('header a:hover');"
                "return e?e.innerText.trim().split('\\n')[0]:null})()")
            print("hover", item["text"], "| actual", hovered, flush=True)
        print("tour_done", flush=True)

    elif command == "products_tour_human":
        import math
        import time
        pos = [100.0, 200.0]
        def move_to(x, y, duration=0.6):
            steps = max(8, int(duration / 0.03))
            start = pos[:]
            for i in range(1, steps + 1):
                k = i / steps
                ease = k * k * (3 - 2 * k)
                cx = start[0] + (x - start[0]) * ease
                cy = start[1] + (y - start[1]) * ease
                cdp.call("Input.dispatchMouseEvent", {
                    "type": "mouseMoved", "x": cx, "y": cy, "button": "none"})
                time.sleep(duration / steps)
            pos[0], pos[1] = x, y
        products = cdp.evaluate(
            "(()=>{const e=[...document.querySelectorAll('header button,header a')]"
            ".find(e=>e.innerText.trim()==='Products');"
            "const r=e.getBoundingClientRect();"
            "return [r.x+r.width/2,r.y+r.height/2]})()")
        print("products", products, flush=True)
        move_to(products[0], products[1], 0.9)
        for _ in range(20):
            state = cdp.evaluate(
                "(()=>{const e=document.querySelector('.navigation-menu_content__VYOa5');"
                "return e?{state:e.getAttribute('data-state'),"
                "opacity:getComputedStyle(e).opacity}:null})()")
            print("panel", state, flush=True)
            if state and state.get("opacity") == "1":
                break
            time.sleep(0.5)
        items = cdp.evaluate(
            "(()=>{const panel=document.querySelector('.navigation-menu_content__VYOa5');"
            "return [...panel.querySelectorAll('a')].slice(0,15).map(a=>{"
            "const r=a.getBoundingClientRect();"
            "return {text:a.innerText.trim().split('\\n')[0],"
            "x:r.x+r.width/2,y:r.y+r.height/2}})})()")
        for item in items or []:
            move_to(item["x"], item["y"], 0.7)
            time.sleep(1.8)
            hovered = cdp.evaluate(
                "(()=>{const e=document.querySelector('header a:hover');"
                "return e?e.innerText.trim().split('\\n')[0]:null})()")
            print("hover", item["text"], "| actual", hovered, flush=True)
        print("tour_done", flush=True)

    elif command == "products_tour_smart":
        import time
        pos = [100.0, 200.0]
        def move_to(x, y, duration=0.5):
            steps = max(8, int(duration / 0.03))
            start = pos[:]
            for i in range(1, steps + 1):
                k = i / steps
                ease = k * k * (3 - 2 * k)
                cdp.call("Input.dispatchMouseEvent", {
                    "type": "mouseMoved",
                    "x": start[0] + (x - start[0]) * ease,
                    "y": start[1] + (y - start[1]) * ease,
                    "button": "none"})
                time.sleep(duration / steps)
            pos[0], pos[1] = x, y
        def panel_state():
            return cdp.evaluate(
                "(()=>{const e=document.querySelector('.navigation-menu_content__VYOa5');"
                "return e?{state:e.getAttribute('data-state'),"
                "opacity:getComputedStyle(e).opacity}:null})()")
        products = cdp.evaluate(
            "(()=>{const e=[...document.querySelectorAll('header button,header a')]"
            ".find(e=>e.innerText.trim()==='Products');"
            "const r=e.getBoundingClientRect();"
            "return [r.x+r.width/2,r.y+r.height/2]})()")
        def open_panel():
            for attempt in range(3):
                move_to(products[0], products[1], 0.6)
                for _ in range(10):
                    state = panel_state()
                    if state and state.get("state") == "open":
                        print("panel_open", state, flush=True)
                        return True
                    time.sleep(0.3)
                print("reopen_retry", attempt, panel_state(), flush=True)
            return False
        open_panel()
        items = cdp.evaluate(
            "(()=>{const panel=document.querySelector('.navigation-menu_content__VYOa5');"
            "return [...panel.querySelectorAll('a')].slice(0,15).map(a=>{"
            "const r=a.getBoundingClientRect();"
            "return {text:a.innerText.trim().split('\\n')[0],"
            "x:r.x+r.width/2,y:r.y+r.height/2}})})()")
        for item in items or []:
            state = panel_state()
            if not state or state.get("state") != "open":
                print("closed_detected_returning", item["text"], state, flush=True)
                open_panel()
            move_to(item["x"], item["y"], 0.55)
            for _ in range(10):
                cdp.call("Input.dispatchMouseEvent", {
                    "type": "mouseMoved", "x": item["x"], "y": item["y"],
                    "button": "none"})
                time.sleep(0.25)
                current = cdp.evaluate(
                    "(()=>{const e=document.querySelector('header a:hover');"
                    "return e?e.innerText.trim().split('\\n')[0]:null})()")
                if current == item["text"]:
                    break
            time.sleep(1.2)
            hovered = cdp.evaluate(
                "(()=>{const e=document.querySelector('header a:hover');"
                "return e?e.innerText.trim().split('\\n')[0]:null})()")
            print("hover", item["text"], "| actual", hovered,
                  "| panel", panel_state(), flush=True)
        print("tour_done", flush=True)

    elif command == "cursor_on":
        uri = "/assets/windows-cursor.png"
        print(json.dumps(cdp.evaluate(
            "(()=>{document.getElementById('elite-virtual-cursor')?.remove();"
            "const c=document.createElement('img');c.id='elite-virtual-cursor';"
            "c.src=" + json.dumps(uri) + ";"
            "c.style.cssText='position:fixed;left:0;top:0;width:32px;height:32px;"
            "z-index:2147483647;pointer-events:none';"
            "document.body.appendChild(c);"
            "window.__eliteCursorMove=(e)=>{c.style.transform="
            "`translate(${e.clientX}px,${e.clientY}px)`};"
            "window.addEventListener('mousemove',window.__eliteCursorMove,true);"
            "return 'cursor on'})()")))
    elif command == "cursor_off":
        print(json.dumps(cdp.evaluate(
            "(()=>{document.getElementById('elite-virtual-cursor')?.remove();"
            "if(window.__eliteCursorMove)"
            "window.removeEventListener('mousemove',window.__eliteCursorMove,true);"
            "return 'cursor off'})()")))
    else:
        raise SystemExit("unknown command")

if __name__ == "__main__":
    main()
