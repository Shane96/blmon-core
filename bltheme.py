#!/usr/bin/env python3
"""
bltheme.py - Web UI 的统一外观（v4.3）：颜色变量、组件样式、图标、SVG 图形、键盘操作。所有页面共用这一份。

  * 不引用任何外部资源（字体、图标、脚本都在这里）
  * 颜色只在 TOKENS 里定义一次；深色 / 浅色只是换变量，页面不写死颜色
  * 主题存在 cookie blmon_theme 里，由服务器直接写进 <html>，换页不会闪
  * 动画只在第一次打开页面时播放，自动刷新时不重播；系统设了“减少动态效果”就全部关掉
"""

import html
import math
import threading

REQ = threading.local()         # 当前请求的主题：webui.Handler 每次请求开始时设置

DARK = """--bg:#070d19;--panel:#0f1a2e;--panel2:#0b1424;--line:#1e2d47;--ink:#e8eef7;--mut:#93a6c1;--acc:#4cc2ff;--accink:#04263a;
--ok:#3ddc97;--okbg:rgba(61,220,151,.12);--bad:#ff7b7b;--badbg:rgba(255,99,99,.14);--warn:#ffc34d;--warnbg:rgba(255,195,77,.13);
--cell:#17483d;--cellink:#a9e8cf;--none:#2b3b57;--glow:0 0 0 1px rgba(76,194,255,.05),0 10px 30px rgba(0,0,0,.35);--sheen:rgba(255,255,255,.05);
--grid:rgba(120,170,230,.045);--aura:rgba(35,110,190,.22);--top:rgba(12,33,61,.88);--track:#1a2942;--scheme:dark;color-scheme:dark"""
LIGHT = """--bg:#edf2f8;--panel:#ffffff;--panel2:#f5f8fc;--line:#d3dde9;--ink:#0e1c30;--mut:#52637b;--acc:#0a66b0;--accink:#ffffff;
--ok:#0b7a4b;--okbg:#e2f5ec;--bad:#bd2323;--badbg:#fdeaea;--warn:#8a5300;--warnbg:#fdf2dc;
--cell:#bfe6d4;--cellink:#0b4f33;--none:#c9d5e3;--glow:0 1px 2px rgba(15,41,74,.06),0 6px 18px rgba(15,41,74,.07);--sheen:rgba(255,255,255,0);
--grid:rgba(15,41,74,.035);--aura:rgba(76,160,230,.16);--top:rgba(15,41,74,.96);--track:#dbe4ee;--scheme:light;color-scheme:light"""

CSS = ":root{" + DARK + "}:root[data-theme=light]{" + LIGHT + "}" + """
html{scrollbar-color:var(--none) transparent}
body{font:15px/1.55 'Segoe UI Variable Text','Segoe UI',system-ui,Arial,sans-serif;font-variant-numeric:tabular-nums;background:var(--bg);min-height:100vh}
body:before{content:"";position:fixed;inset:0;z-index:-1;pointer-events:none;background:
radial-gradient(900px 420px at 78% -8%,var(--aura),transparent 70%),linear-gradient(var(--grid) 1px,transparent 1px) 0 0/44px 44px,linear-gradient(90deg,var(--grid) 1px,transparent 1px) 0 0/44px 44px}
.mono,code{font-family:'Cascadia Mono',Consolas,'SFMono-Regular',Menlo,monospace}
.banner{background:#011739;border:0} .banner img{height:46px}
.bar-top{position:sticky;top:0;z-index:20;background:var(--top);-webkit-backdrop-filter:blur(10px);backdrop-filter:blur(10px);border-bottom:1px solid rgba(120,170,230,.18);color:#e8eef7}
.bar-top .in1{padding:4px clamp(12px,1.6vw,40px);display:flex;align-items:center;gap:14px;min-height:54px}
.logo{display:flex;align-items:center;gap:9px;font-weight:650;font-size:15px;white-space:nowrap;color:#fff;text-decoration:none} .logo svg{color:#4cc2ff}
.bar-top nav{flex:1;display:flex;gap:2px;padding:0;border:0;background:none;overflow:visible;flex-wrap:wrap;min-width:0}
.bar-top nav a,.more>button{padding:8px 14px;border:0;border-radius:8px;color:#b4c6de;font-size:15px;transition:background .15s,color .15s;flex:none;white-space:nowrap} .bar-top nav.one{flex-wrap:nowrap}
.more{position:relative;flex:none} .more[hidden],.mm[hidden]{display:none} .more>button{background:none;font-family:inherit;font-weight:400;height:auto;line-height:inherit;cursor:pointer;display:flex;align-items:center;gap:6px} .more>button:after{content:'';width:6px;height:6px;border:solid currentColor;border-width:0 1.5px 1.5px 0;transform:translateY(-2px) rotate(45deg)} .more>button:hover,.more>button[aria-expanded=true]{background:rgba(255,255,255,.07);color:#fff}
.mm{position:absolute;top:calc(100% + 6px);right:0;min-width:180px;padding:6px;background:#10203a;border:1px solid rgba(120,170,230,.28);border-radius:12px;box-shadow:0 14px 34px rgba(0,0,0,.45);z-index:30} .bar-top nav .mm a{display:block;padding:11px 14px;font-size:14.5px}
nav.sub{display:flex;gap:4px;flex-wrap:wrap;margin:0 0 16px;padding:0;border:0;background:none} .sub a{padding:8px 14px;border:0;border-radius:8px;color:var(--mut);text-decoration:none;font-size:14.5px;white-space:nowrap} .sub a:hover{color:var(--ink);background:var(--panel)} .sub a.on{background:color-mix(in srgb,var(--acc) 16%,transparent);color:var(--ink);font-weight:600} @media(max-width:640px){.sub a{padding:8px 11px;font-size:14px}}
.bar-top nav a:hover{background:rgba(255,255,255,.07);color:#fff} .bar-top nav a.on{background:rgba(76,194,255,.16);color:#fff}
.ib kbd{display:none} @media(max-width:1180px){.pulse .tx,.ib .tx{display:none} .bar-top nav a,.more>button{padding:8px 11px}} @media(max-width:640px){.bar-top nav{gap:1px} .bar-top nav a,.more>button{padding:8px 6px;font-size:13.5px} .act .big{display:none}} @media(max-width:359px){.bar-top nav a,.more>button{padding:8px 4px;font-size:12.5px}}
.act{display:flex;align-items:center;gap:8px;flex:0 1 auto;flex-wrap:wrap;justify-content:flex-end} .act form{margin:0}
.ib{display:inline-flex;align-items:center;gap:7px;height:32px;padding:0 10px;border-radius:8px;border:1px solid rgba(150,190,235,.24);background:rgba(255,255,255,.04);color:#cfdcec;font:500 13px/1 inherit;cursor:pointer}
a.ib{text-decoration:none} .ib:hover{background:rgba(255,255,255,.1);color:#fff} .ib kbd{font:11px/1 Consolas,monospace;color:#93a6c1;border:1px solid rgba(150,190,235,.24);border-radius:4px;padding:2px 4px}
.pulse{display:inline-flex;align-items:center;gap:7px;font-size:13px;color:#cfdcec;white-space:nowrap;text-decoration:none} .pulse i{width:8px;height:8px;border-radius:50%;background:#3ddc97;animation:pulse 2.4s ease-out infinite}
.pulse.warn i{background:#ffc34d;animation:none} .pulse.bad i{background:#ff7b7b;animation:none}
@keyframes pulse{0%{box-shadow:0 0 0 0 rgba(61,220,151,.55)}70%,100%{box-shadow:0 0 0 8px rgba(61,220,151,0)}}
main{max-width:1320px;margin:20px auto 40px;padding:0 20px}
.card,.kpi,.verdict,.msg{border-radius:12px} .card,.kpi{background:linear-gradient(180deg,var(--sheen),transparent 90px),var(--panel);border:1px solid var(--line);box-shadow:var(--glow)}
.card{overflow:hidden} .card h3{border:0;border-bottom:1px solid var(--line);padding:13px 18px;font-size:15px;font-weight:650;letter-spacing:0;text-transform:none;align-items:baseline;gap:12px}
.card h3 span{font-size:13px;text-align:right}
.kpi{padding:14px 18px} .kpi .n{font-size:28px;font-weight:600;letter-spacing:-.5px} .kpi .l,.row label.t,th{letter-spacing:0;text-transform:none;font-size:13px}
.kpi .l{margin-top:2px} th{font-weight:600;background:transparent} th,td{padding:9px 18px} tr:last-child td{border-bottom:0} tr:hover td{background:var(--panel2)}
.verdict{border:1px solid;border-color:color-mix(in srgb,var(--ok) 40%,transparent);font-size:16px;font-weight:650;padding:13px 18px}
.verdict.bad{border-color:color-mix(in srgb,var(--bad) 45%,transparent)} .verdict a{color:inherit}
.msg{border:1px solid;padding:10px 16px}
.pill{white-space:nowrap;border-radius:999px;padding:2px 10px;font-weight:600} .p-na{background:var(--panel2);box-shadow:inset 0 0 0 1px var(--line);color:var(--mut)}
input[type=text],input[type=password],input[type=number],input[type=email],input[type=date],input[type=time],input[type=datetime-local],select,textarea{border-radius:8px;background:var(--panel2);color:var(--ink);border:1px solid var(--line)}
input:focus,select:focus,textarea:focus{outline:2px solid var(--acc);outline-offset:0}
button{border-radius:8px;border:1px solid var(--acc);background:var(--acc);color:var(--accink);font-weight:650;transition:filter .15s} button:hover{filter:brightness(1.08)}
button.sec{background:transparent;color:var(--acc)} td button.sec{white-space:nowrap;margin:2px 0} button.danger{border-color:color-mix(in srgb,var(--bad) 45%,transparent);border-radius:8px} button:disabled{opacity:.55;cursor:default}
.chip{border-radius:999px;background:var(--panel);color:var(--mut)} .chip[aria-pressed=true]{background:color-mix(in srgb,var(--acc) 16%,transparent);border-color:var(--acc);color:var(--ink)}
.crumb a{border-radius:8px;background:var(--panel)} .strip i{background:var(--ok);opacity:.75} .strip i.bad{opacity:1} .strip i.none{background:var(--none);opacity:1}
.bars i{background:var(--acc);opacity:.8;transition:opacity .15s} .bars i:hover{opacity:1} .bars i.odd{background:var(--warn);opacity:1} .bars i.bad{background:var(--bad)}
.heat{grid-template-columns:repeat(16,1fr);gap:3px} .heat a,.heat span{border-radius:4px;background:var(--cell);color:var(--cellink)} .heat span{background:var(--panel2);color:var(--mut)}
.heat a.bad{background:var(--bad);color:#2a0505} .grade{border-radius:12px}
.map{display:grid;grid-template-columns:repeat(auto-fill,minmax(13px,1fr));gap:3px} .map a{aspect-ratio:1;border-radius:3px;background:var(--cell);transition:transform .12s}
.map a:hover,.map a:focus-visible{transform:scale(1.5);outline:1px solid var(--ink)} .map a.warn{background:var(--warn)} .map a.bad{background:var(--bad);box-shadow:0 0 10px color-mix(in srgb,var(--bad) 60%,transparent)} .map a.na{background:var(--none)}
.hosts{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:8px;margin-bottom:14px} .hosts a{display:block;padding:8px 12px;border-radius:9px;border:1px solid var(--line);background:var(--panel2);color:var(--ink);text-decoration:none;overflow-wrap:anywhere}
.hosts a:hover{border-color:var(--acc)} .hosts a small{display:block;color:var(--mut);font-size:12px} .hosts a:before{content:"";display:inline-block;width:8px;height:8px;border-radius:50%;background:var(--ok);margin-right:8px;vertical-align:1px}
.hosts a.bad{border-color:color-mix(in srgb,var(--bad) 55%,transparent)} .hosts a.bad:before{background:var(--bad)} .hosts a.warn:before{background:var(--warn)} .hosts a.na:before{background:var(--none)}
.hero{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin-bottom:16px} .hero .kpi{display:flex;align-items:center;gap:14px;min-width:0} .hero .kpi>div{min-width:0}
.gauge{flex:none;width:86px;height:86px} .gauge circle{fill:none;stroke-width:8;stroke-linecap:round} .gauge .t{stroke:var(--track)} .gauge .v{stroke:var(--ok)} .gauge .v.warn{stroke:var(--warn)} .gauge .v.bad{stroke:var(--bad)} .gauge .v.na{stroke:var(--none)}
.gauge text{font:600 19px 'Segoe UI',Arial,sans-serif;fill:var(--ink);text-anchor:middle} .spark{display:block;width:100%;height:46px;margin-top:8px} .spark path{fill:none;stroke:var(--acc);stroke-width:2;vector-effect:non-scaling-stroke;stroke-linejoin:round}
.spark .a{fill:var(--acc);opacity:.14;stroke:none}
.first .gauge .v{animation:arc .9s cubic-bezier(.2,.7,.2,1) backwards} .first .bars i,.first .strip i{animation:grow .5s ease-out backwards;transform-origin:bottom} .first .spark .l{animation:draw 1s ease-out} .nw{white-space:nowrap}
@keyframes arc{from{stroke-dasharray:0 100}} @keyframes grow{from{transform:scaleY(0)}} @keyframes draw{from{clip-path:inset(-4px 100% -4px 0)}to{clip-path:inset(-4px)}}
.cmd{border:1px solid var(--line);border-radius:14px;background:var(--panel);color:var(--ink);width:min(620px,94vw);padding:0;margin-top:12vh;box-shadow:0 30px 80px rgba(0,0,0,.55)} .cmd::backdrop{background:rgba(3,8,18,.6)}
.cmd input{width:100%;border:0!important;border-bottom:1px solid var(--line)!important;border-radius:0!important;background:none!important;padding:16px 18px;font:16px 'Segoe UI',Arial,sans-serif;outline:0!important}
.cmd ul{list-style:none;margin:0;padding:6px;max-height:46vh;overflow:auto} .cmd li{display:flex;justify-content:space-between;gap:12px;padding:9px 12px;border-radius:8px;cursor:pointer} .cmd li small{color:var(--mut)}
.cmd li[aria-selected=true]{background:color-mix(in srgb,var(--acc) 18%,transparent)} .cmd p{margin:0;padding:10px 18px;border-top:1px solid var(--line);color:var(--mut);font-size:12px} .cmd kbd{font:11px Consolas,monospace;border:1px solid var(--line);border-radius:4px;padding:1px 5px}
.login{max-width:400px;margin:9vh auto 0} .login h1{font-size:24px;margin:0 0 4px} .login .card{margin-top:18px} .login button{width:100%;padding:11px}
@media(max-width:1100px){.ib kbd,.ib .tx{display:none}}
@media(max-width:359px){.bar-top .logo{font-size:0;gap:0}} @media(max-width:900px){.bar-top{position:relative} .bar-top .in1{flex-wrap:wrap;padding:9px 12px 0;gap:8px 10px} .bar-top nav{order:3;flex:1 0 100%;padding-bottom:7px} .act{margin-left:auto} .ib{height:36px} .pulse .tx{display:none}}
@media(max-width:640px){main{padding:0 12px} th,td{padding:8px 14px} .hero{grid-template-columns:1fr 1fr} .hero .kpi{padding:12px;gap:10px;flex-wrap:wrap} .gauge{width:66px;height:66px} .card h3{flex-wrap:wrap} .act .out{display:none}}
/* ---- 总览和大屏共用的四块 */
:root{--fb:#c62f35;--fbi:#ffffff;--fw:#ffc34d;--fwi:#241700}
.tiles,.blks{display:grid;gap:12px;margin-bottom:12px} .tiles{grid-template-columns:1.9fr repeat(5,minmax(0,1fr))} .verdict.warn{border-color:var(--warn);background:var(--warnbg);color:var(--warn)} .blks{grid-template-columns:repeat(auto-fit,minmax(min(148px,100%),1fr))}
.tile,.blk{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:10px 16px;min-width:0;color:var(--ink);text-decoration:none} .blk{padding:11px 14px}
.tile span,.tile small,.blk span,.blk small{display:block;font-size:13px;color:var(--mut)} .tile b{display:block;font-size:30px;line-height:1.3;font-weight:600;white-space:nowrap} .blk span{font-weight:600} .blk b{display:block;font-size:17px;line-height:1.35;margin:2px 0}
.blk small{overflow-wrap:break-word} .tv .blk small{display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden} .blk.ok b{color:var(--ok)} .blk.na{border-style:dashed} a.blk:hover,a.tile:hover{border-color:var(--acc)} .tile.sla{position:relative} .tile.sla.ok b{color:var(--ok)} .tile.sla.na{border-style:dashed} .meter{height:6px;border-radius:3px;background:color-mix(in srgb,currentColor 22%,transparent);overflow:hidden;margin:2px 0 5px} .meter i{display:block;height:100%;background:currentColor;border-radius:3px;min-width:2px} .tile.sla.ok .meter i{background:var(--ok)}
.mos{display:flex;gap:8px;padding:12px 16px;flex-wrap:wrap;border-top:1px solid var(--line)} .mo{flex:1 1 90px;padding:8px 12px;border-radius:8px;background:var(--panel2)} .mo b{display:block;font-size:16px} .mo.ok b{color:var(--ok)} .mo.bad b{color:var(--bad)} .mo small{color:var(--mut)} .svc .budget{display:inline-block;vertical-align:middle;margin-right:6px}
.tile.bad,.blk.bad{background:var(--fb);border-color:var(--fb);color:var(--fbi)} .tile.warn,.blk.warn{background:var(--fw);border-color:var(--fw);color:var(--fwi)} .tile.bad *,.blk.bad *,.tile.warn *,.blk.warn *{color:inherit}
.two{grid-template-columns:minmax(0,5fr) minmax(0,6fr)!important;gap:12px!important;align-items:start;margin-bottom:16px} .svc th,.svc td{padding:7px 12px;font-size:14px} .svc th{text-align:right} .svc th:first-child{text-align:left}
.svc td.n{text-align:right} .svc td.z{color:var(--mut)} .svc td.nr{text-align:center;color:var(--mut)} .svc td.fw,.svc tr:hover td.fw{background:var(--fw);color:var(--fwi);font-weight:650} .svc td.fb,.svc tr:hover td.fb{background:var(--fb);color:var(--fbi);font-weight:650}
.ln summary,.ln summary span{color:var(--ink)} .sh{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin:0 0 8px} .sh h2{margin:0;flex:1} .btn2{padding:8px 14px;border:1px solid var(--line);border-radius:8px;text-decoration:none;color:var(--acc);font-size:14px} .two2{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:0 16px} .none{color:var(--ok)} .prob.ln{display:block;padding:0} .ln summary{display:grid;grid-template-columns:70px minmax(0,150px) minmax(0,1fr) auto;gap:10px;align-items:center;padding:7px 16px;font-size:14px;cursor:pointer;list-style:none} .ln summary::-webkit-details-marker{display:none}
.ln summary:hover{background:var(--panel2)} .ln summary i{font-style:normal;font-size:12px;font-weight:650;border-radius:4px;padding:1px 0;text-align:center} .ln i.bad{background:var(--fb);color:var(--fbi)} .ln i.warn{background:var(--fw);color:var(--fwi)}
.ln summary b,.ln summary span{min-width:0;overflow-wrap:anywhere} .ln summary em{font-style:normal;color:var(--mut);white-space:nowrap} .ln summary em:after{content:"\\25B8";margin-left:8px} .ln[open] summary em:after{content:"\\25BE"}
.ln .x{padding:2px 16px 10px 96px;font-size:14px} .ln .x p{margin:0 0 4px;overflow-wrap:anywhere} .more>summary{padding:9px 16px;cursor:pointer;color:var(--acc);font-size:14px} div.ln.muted{padding:9px 16px}
@media(max-width:1500px){.pulse .tx{display:none}}
@media(max-width:1100px){.two{grid-template-columns:minmax(0,1fr)!important}}
@media(max-width:640px){.tiles,.blks{grid-template-columns:repeat(2,minmax(0,1fr));gap:8px} .tile{padding:9px 12px} .tile b{font-size:24px} .tile.sla{grid-column:1/-1} .svc th,.svc td{padding:7px 6px;font-size:13px} .ln summary{grid-template-columns:66px minmax(0,1fr) auto} .ln summary span{grid-column:1/-1;grid-row:2;white-space:normal} .ln .x{padding-left:16px}}
.wall .tiles,.wall .blks,.wall .two{margin:0} .tv .wg.two{align-items:stretch} .tv .ln summary em:after{content:none} .tv .tiles,.tv .blks,.tv .two{gap:1.04vw!important} .tv .tile{padding:.9vw 1.3vw} .tv .tile b{font-size:3.5vw;line-height:1.15} .tv .meter{height:.7vw;border-radius:.35vw} .tv .tile span,.tv .tile small{font-size:1.1vw}
.tv .blk{padding:1.1vw 1.2vw;min-height:9vw} .tv .blk span{font-size:1.15vw} .tv .blk b{font-size:1.5vw} .tv .blk small{font-size:1vw} .tv .svc th,.tv .svc td{font-size:1.15vw;padding:.68vw .94vw} .tv .card h3{font-size:1.2vw} .tv .card h3 span{font-size:1vw}
.tv .ln summary{font-size:1.15vw;padding:.62vw 1.2vw;grid-template-columns:5.4vw minmax(0,12vw) minmax(0,1fr) auto;gap:.9vw} .tv .ln summary i{font-size:.95vw} .tv .ln .x{display:none} 
/* 看起来舒服：只有“严重”那一格是实色，其余用淡底加彩色字；行距放宽，去掉多余的线 */
.tile,.blk{border-radius:14px} .tile{padding:14px 18px} .blk{padding:14px 16px} .tiles,.blks{gap:14px;margin-bottom:14px} .two{gap:14px!important} .two .card{border-radius:14px}
.blk.bad,.tile.sla.bad{background:color-mix(in srgb,var(--bad) 13%,var(--panel));border-color:color-mix(in srgb,var(--bad) 38%,transparent);color:var(--ink)} .blk.warn,.tile.warn{background:color-mix(in srgb,var(--warn) 11%,var(--panel));border-color:color-mix(in srgb,var(--warn) 34%,transparent);color:var(--ink)}
.blk.bad b,.tile.sla.bad b{color:var(--bad)} .blk.warn b,.tile.warn b{color:var(--warn)} .tile.sla.bad .meter i{background:var(--bad)} .tile.sla.warn .meter i{background:var(--warn)} .tile.sla small,.tile.sla span,.tile.warn span,.tile.warn small{color:var(--mut)} .blk.bad span,.blk.bad small,.blk.warn span,.blk.warn small{color:var(--ink);opacity:.86}
.svc td{border-bottom-color:color-mix(in srgb,var(--line) 60%,transparent)} .svc td.fw,.svc tr:hover td.fw{background:none;color:var(--warn)} .svc td.fb,.svc tr:hover td.fb{background:none;color:var(--bad)} .ln{border-bottom-color:color-mix(in srgb,var(--line) 60%,transparent)}
.ln summary{padding-top:9px;padding-bottom:9px} .ln summary i.bad{background:color-mix(in srgb,var(--bad) 16%,transparent);color:var(--bad)} .ln summary i.warn{background:color-mix(in srgb,var(--warn) 15%,transparent);color:var(--warn)}
.tv .tile,.tv .blk,.tv .two .card{border-radius:.9vw} .tile b.w{letter-spacing:-.3px} .tv .tile b.w{font-size:2.1vw;line-height:1.9} .tv .tile b#clock{font-size:2.7vw;line-height:1.5} .tv .two .in{font-size:1.2vw} a.mon{display:grid;color:inherit;text-decoration:none;min-width:0} a.mon:hover .tile{filter:brightness(1.1)} .col{display:grid;gap:14px;min-width:0;align-content:start} .col .card{margin:0} .svc th{white-space:normal} .col .svc th,.col .svc td{padding-left:10px;padding-right:10px} .tv .col .svc th,.tv .col .svc td{padding-left:.94vw;padding-right:.94vw}
@media(max-width:640px){.svc th,.svc td{padding:7px 5px;font-size:12px} .svc td:first-child,.svc th{white-space:normal}}
.bar-top nav:empty{display:none} .bar-top nav:empty+.act{margin-left:auto}
/* ---- 管理员总览：控制台 */
.vl{font-size:16px;line-height:1.5;margin:0 0 14px;padding:12px 18px;border-radius:14px;border:1px solid var(--line);background:var(--panel);color:var(--mut)} .vl b{color:var(--ink);font-weight:650} .vl a{color:inherit} .vl.bad{border-color:color-mix(in srgb,var(--bad) 40%,transparent);background:linear-gradient(90deg,color-mix(in srgb,var(--bad) 14%,transparent),transparent 60%),var(--panel)} .vl.ok{border-color:color-mix(in srgb,var(--ok) 34%,transparent)}
.dk .tile.bad{background:color-mix(in srgb,var(--bad) 13%,var(--panel));border-color:color-mix(in srgb,var(--bad) 42%,transparent);color:var(--ink)} .dk .tile.bad b{color:var(--bad)} .dk .tile.bad span,.dk .tile.bad small{color:var(--ink);opacity:.86} .dk .tile b.w{font-size:24px;line-height:39px} .dk .tile small{overflow-wrap:anywhere} .dk .tile.sla.na b{font-size:24px;line-height:39px;white-space:normal} @media(min-width:641px) and (max-width:1100px){.dk .tile b.w{font-size:19px}}
.core .nm{font-size:14px;fill:var(--mut)} .core .nm.bad{fill:var(--bad);font-weight:600} .core .nm.warn{fill:var(--warn)} .two.act{grid-template-columns:minmax(0,6fr) minmax(0,5fr)!important}
.deck{display:grid;grid-template-columns:330px minmax(0,1fr);gap:18px;align-items:center;margin:2px 0 14px} .dk{min-width:0;display:grid;gap:14px} .dk .tiles,.dk .card{margin:0}
.core{width:100%;display:block;--c:var(--acc)} .core.bad{--c:var(--bad)} .core.warn{--c:var(--warn)} .core.ok{--c:var(--ok)} .core.na{--c:var(--mut)} .core .tk path{stroke:var(--acc);opacity:.4;stroke-width:1.2}
.seg{fill:none;stroke-width:11;stroke:var(--ok);transition:stroke-width .15s} .seg.bad{stroke:var(--bad)} .seg.warn{stroke:var(--warn)} .seg.na{stroke:var(--none)} a:hover .seg,a:focus-visible .seg{stroke-width:16} :root:not([data-theme=light]) .seg{filter:drop-shadow(0 0 5px color-mix(in srgb,currentColor 0%,transparent))}
.core .in1{fill:none;stroke:var(--acc);opacity:.3;stroke-dasharray:2 6} .core .in2{fill:color-mix(in srgb,var(--acc) 5%,transparent);stroke:color-mix(in srgb,var(--acc) 34%,transparent)} .core .swp{transform-origin:150px 150px;animation:spin 6s linear infinite} .core .swp path{fill:color-mix(in srgb,var(--acc) 17%,transparent)}
.core .hub{fill:var(--bg);stroke:var(--c);stroke-width:1.5} .core .n,.core .l{text-anchor:middle} .core text{font-family:'Segoe UI',Arial,sans-serif} .core .n{font-size:46px;font-weight:600;fill:var(--c)} .core .l{font-size:14px;fill:var(--mut)} @keyframes spin{to{transform:rotate(360deg)}}
.l24 .in{padding:10px 18px 9px} .ln24{display:grid;grid-template-columns:118px minmax(0,1fr) 150px 56px 58px;align-items:center;gap:14px;font-size:13px;color:var(--mut);text-decoration:none;padding:3px 0} .ln24:hover{color:var(--ink)} .ln24 i{display:grid;grid-template-columns:repeat(48,1fr);gap:2px} .ln24 b{height:9px;border-radius:2px;background:color-mix(in srgb,var(--acc) 15%,transparent)} .ln24 b.na{background:none;border:1px solid var(--line)} .ln24 b.bad{background:var(--bad)} .ln24 b.warn{background:var(--warn)}
.ln24 em{font-style:normal;color:var(--mut)} .ln24 em.ok{color:var(--ok)} .ln24 em.bad{color:var(--bad);font-weight:600} .ln24 em.warn{color:var(--warn)} .ln24 u{text-decoration:none;text-align:right} .ln24>span:first-child{color:var(--ink)} .ln24.hd,.ln24.hd>span:first-child{color:var(--mut);font-size:12px} .hrs{display:flex;justify-content:space-between;font-size:12px;color:var(--mut)}
@media(max-width:1100px){.two.act{grid-template-columns:minmax(0,1fr)!important}} @media(max-width:1000px){.deck{grid-template-columns:minmax(0,1fr)} .core{max-width:250px;margin:auto}} @media(max-width:640px){.ln24{grid-template-columns:92px minmax(0,1fr) 92px;gap:8px} .ln24 u{display:none} .ln24 em{white-space:normal} .ln24 i{gap:1px} .ln24 b{border-radius:1px} .hrs span:nth-child(even){display:none} .l24 .in{padding:10px 12px}}
@media(prefers-reduced-motion:reduce){.swp,.sw{animation:none!important}}
/* ---- 大屏 */
/* 平常：整页可以往下拉，内容全部列出。全屏（body.tv，由脚本加上）：刚好一屏，放不下的轮流显示 */
.wall:not(.tv) .wg{align-items:start}
.tv main{height:100vh;min-height:0!important;overflow:hidden} .tv .bar-top{display:none} .tv #live{min-height:0} .tv .wg{flex:1;min-height:0;grid-template-rows:minmax(0,1fr)} .tv .wg>*,.tv .wg>div>.card{min-height:0;overflow:hidden} .tv .wg>div:not(.col)>.card{flex:1 1 0}
.tv .prob[hidden],.tv .hosts a[hidden]{display:none} .pg{margin-left:8px;color:var(--ink);font-weight:600}
.wall main{max-width:none;margin:0;padding:18px 24px;min-height:calc(100vh - 54px);display:flex;flex-direction:column} .wall #live{flex:1;display:flex;flex-direction:column;gap:16px}
.wall .bar-top .in1{max-width:none} .wh{display:flex;align-items:center;gap:20px;justify-content:space-between} .wh h1{margin:0;font-size:clamp(24px,2.3vw,44px);line-height:1.15;letter-spacing:-.5px} .wh p{margin:4px 0 0;color:var(--mut);font-size:clamp(14px,1.05vw,20px)}
.wh.ok h1{color:var(--ok)} .wh.bad h1{color:var(--bad)} .wh.warn h1{color:var(--warn)} .clock{text-align:right;font-size:clamp(28px,2.9vw,56px);line-height:1;font-weight:300} .clock small{display:block;font-size:clamp(13px,.9vw,17px);color:var(--mut);font-weight:400;margin-top:6px}
.wall .hero{margin:0;grid-template-columns:repeat(auto-fit,minmax(230px,1fr))} .wall .gauge{width:clamp(80px,6.2vw,118px);height:clamp(80px,6.2vw,118px)} .wall .kpi .n{font-size:clamp(24px,1.9vw,38px)}
.wg{flex:1;display:grid;grid-template-columns:1.25fr 1.25fr 1fr;gap:16px;min-height:0} .wg .card{margin:0;display:flex;flex-direction:column} .wg .prob{font-size:clamp(14px,.95vw,18px)} .wg .prob .who{flex-basis:190px} .wg .map{grid-template-columns:repeat(24,1fr)}
.tick{overflow:hidden;white-space:nowrap;border:1px solid var(--line);border-radius:10px;background:var(--panel);padding:9px 0} .tick div{display:inline-block;padding-left:100%;animation:tick 70s linear infinite} .tick:hover div{animation-play-state:paused} .tick span{margin-right:46px}
@keyframes tick{to{transform:translateX(-100%)}} @media(max-width:1100px){.wg{grid-template-columns:1fr}.wh{flex-wrap:wrap}}
/* ---- 自动排版：宽就多排几格，窄就叠起来（位置由脚本 fit 算；没有脚本时照顺序一格一格排） */
main:has(#live),body:has(#live) .bar-top .in1{max-width:none;padding-left:clamp(12px,1.6vw,40px);padding-right:clamp(12px,1.6vw,40px)}
main .card{container-type:inline-size}
.fit{position:relative} .fit .grid,.fit .grid>div,.fit .wg,.fit .wg>.col,.fit #setup,.fit>div:not([class]):has(>.card){display:contents} .fit .fi{position:absolute;margin:0!important;box-sizing:border-box} .fit.go .fi{transition:left .25s,top .25s}
@container (min-width:900px){.map{grid-template-columns:repeat(40,1fr)} .ln summary{grid-template-columns:70px minmax(0,290px) minmax(0,1fr) auto}}
@container (max-width:560px){.ln summary{grid-template-columns:66px minmax(0,1fr) auto} .ln summary span{grid-column:2/-1;grid-row:2} .ln .x{padding-left:16px} .prob{flex-wrap:wrap} .prob .who{flex-basis:100%}
.ln24{grid-template-columns:88px minmax(0,1fr) 92px;gap:8px} .ln24 u{display:none} .svc th,.svc td{padding:7px 6px;font-size:13px} th,td{padding:8px 10px}}
@media(min-width:641px) and (max-width:960px){.tiles{grid-template-columns:repeat(5,minmax(0,1fr))} .tiles>:first-child{grid-column:1/-1}} @media(max-width:430px){.svc th,.svc td{padding:7px 3px!important;font-size:11.5px}}
@media(min-width:2300px){body:not(.wall),body.wall:not(.tv):not(:has(.fl)){zoom:1.2;min-height:calc(100vh/1.2)} body.wall:not(.tv):not(:has(.fl)) main{min-height:calc(100vh/1.2 - 54px)}} @media(min-width:3200px){body:not(.wall),body.wall:not(.tv):not(:has(.fl)){zoom:1.55;min-height:calc(100vh/1.55)} body.wall:not(.tv):not(:has(.fl)) main{min-height:calc(100vh/1.55 - 54px)}}
@media print{.fit{height:auto!important} .fit .fi{position:static!important;width:auto!important;min-height:0!important;margin:0 0 12px!important}}
@media(prefers-reduced-motion:reduce){*,*:before,*:after{animation:none!important;transition:none!important} .tick{white-space:normal;padding:9px 16px} .tick div{padding:0}}
@media print{.bar-top,nav.sub,.tools,button{display:none!important} body{background:#fff}}
"""

ICON = {
    "logo": '<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12h4l3-8 5 16 3-8h5"/></svg>',
    "search": '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-4-4"/></svg>',
    "theme": '<svg width="16" height="16" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9" fill="none" stroke="currentColor" stroke-width="2"/><path d="M12 3a9 9 0 0 1 0 18z" fill="currentColor"/></svg>',
}

JS = r"""
(function(){
  var d = document, root = d.documentElement, calm = matchMedia('(prefers-reduced-motion: reduce)').matches;
  d.body.classList.add('first'); setTimeout(function(){ d.body.classList.remove('first'); }, 1400);
  if (!calm) [].forEach.call(d.querySelectorAll('.kpi .n'), function(e){
    var m = /^(\d{1,6})$/.exec(e.textContent.trim()); if (!m || +m[1] < 3) return;
    var to = +m[1], t0 = null; requestAnimationFrame(function f(t){ if (!e.isConnected) return; t0 = t0 || t; var k = Math.min(1, (t - t0) / 700); e.textContent = Math.round(to * (1 - Math.pow(1 - k, 3))); if (k < 1) requestAnimationFrame(f); });
  });
  function theme(){ var n = root.dataset.theme === 'light' ? 'dark' : 'light'; root.dataset.theme = n; d.cookie = 'blmon_theme=' + n + ';path=/;max-age=31536000;SameSite=Strict'; }
  var tb = d.getElementById('theme'); if (tb) tb.addEventListener('click', theme);
  var fs = d.getElementById('full'); if (fs) fs.addEventListener('click', function(){ d.fullscreenElement ? d.exitFullscreen() : root.requestFullscreen(); });
  // 全屏轮播：每个面板算出一屏放得下几项，10 秒换一页，右上角写 “1–5 of 14”
  var page = 0;
  function tv(){ return innerWidth >= 1000 && (!!d.fullscreenElement || matchMedia('(display-mode: fullscreen)').matches || /[?&]tv=1/.test(location.search)); }
  function rotate(card, sel, step){
    var it = [].slice.call(card.querySelectorAll(sel)), h = card.querySelector('h3 span'), pg = h && h.querySelector('.pg');
    it.forEach(function(x){ x.hidden = false; }); if (pg) pg.remove();
    if (!step || !it.length) return;
    var end = card.getBoundingClientRect().bottom - 2, pages = [], i = 0;
    while (i < it.length) {
      it.forEach(function(x, k){ x.hidden = k < i; });
      var n = i; while (n < it.length && it[n].getBoundingClientRect().bottom <= end) n++;
      n = Math.max(n, i + 1); pages.push([i, n]); i = n;
    }
    var p = pages[page % pages.length]; it.forEach(function(x, k){ x.hidden = k < p[0] || k >= p[1]; });
    if (pages.length > 1 && h) { pg = d.createElement('b'); pg.className = 'pg'; pg.textContent = 'showing ' + (p[0] + 1) + '\u2013' + p[1] + ' of ' + it.length; h.appendChild(pg); }
  }
  function layout(){
    var on = tv(); d.body.classList.toggle('tv', on);
    [].forEach.call(d.querySelectorAll('.wall .wg .card'), function(c){
      var m = c.querySelector('.map'), box = c.querySelector('.in');
      if (m) { m.style.gridTemplateColumns = ''; if (on) for (var n = 24; n <= 72 && c.scrollHeight > c.clientHeight + 1; n += 6) m.style.gridTemplateColumns = 'repeat(' + n + ',1fr)'; }
      if (c.querySelector('.hosts')) rotate(c, '.hosts a', on && c.scrollHeight > c.clientHeight + 1); else rotate(c, '.prob', on);
    });
  }
  // 大屏响声：严重问题变多时响三下。浏览器要求先点一下才准出声，所以每次打开页面要按一次
  var ac = null, badN = null, sb = d.getElementById('snd');
  function beep(n){ if (!ac) return; for (var i = 0; i < n; i++) { var o = ac.createOscillator(), g = ac.createGain(), t = ac.currentTime + i * .45; o.frequency.value = 880; o.connect(g); g.connect(ac.destination);
    g.gain.setValueAtTime(.0001, t); g.gain.exponentialRampToValueAtTime(.25, t + .02); g.gain.exponentialRampToValueAtTime(.0001, t + .3); o.start(t); o.stop(t + .32); } }
  function alarm(){ var h = d.querySelector('[data-bad]'); if (!h) return; var n = +h.dataset.bad; if (badN !== null && n > badN) { beep(3); d.body.dataset.beeps = +(d.body.dataset.beeps || 0) + 1; } badN = n; }
  if (sb) sb.addEventListener('click', function(){ if (ac) { ac.close(); ac = null; } else { ac = new (window.AudioContext || window.webkitAudioContext)(); beep(1); }
    sb.textContent = ac ? 'Sound on' : 'Sound off'; sb.setAttribute('aria-pressed', String(!!ac)); });
  if (d.body.classList.contains('wall')) {
    alarm();
    layout(); addEventListener('resize', layout); d.addEventListener('fullscreenchange', layout); setInterval(function(){ page++; layout(); }, 10000);
    var lv = d.getElementById('live'); if (lv) new MutationObserver(function(){ layout(); alarm(); }).observe(lv, {childList: true});
  }
  // 自动排版。每一块要多宽由内容决定：窄了会挤、会切到的，才给多一格；有问题的先给大。
  // 同样的画面大小，自动更新后每一块留在原来的那一栏，不会跳来跳去
  var box = d.getElementById('live'), was = {}, ro = null, busy = 0;
  function items(p, out){ [].forEach.call(p.children, function(c){ if (/^(STYLE|SCRIPT)$/.test(c.tagName)) return;
    if (c.matches('.grid,.wg,#setup,div:not([class]):has(>.card)') || (c.parentNode !== box && c.matches('.grid>div,.wg>.col,.wg>div:not(.card)'))) items(c, out); else out.push(c); }); return out; }
  function fit(){
    if (!box || box.classList.contains('fl') || box.closest('.nq') || tv0()) { if (box && box.classList.contains('fit')) undo(); return; }
    var W = box.clientWidth, G = 16, n = Math.max(1, Math.min(4, Math.floor((W + G) / (590 + G))));
    if (n < 2) { undo(); return; }
    box.classList.add('fit');
    var L = items(box, []).filter(function(c){ return c.offsetParent !== null || c.classList.contains('fi'); }), cw = (W - G * (n - 1)) / n, wide = function(s){ return s * cw + (s - 1) * G; };
    var isc = L.map(function(c){ return c.classList.contains('card'); }), cards = isc.filter(Boolean).length, key = n + '/' + Math.round(W / 40), old = was.key === key ? was.at : {}, seen = {}, H = [], can = L.map(function(){ return []; });
    L.forEach(function(c, i){ var h = c.querySelector('h3'), k = isc[i] ? (h ? h.firstChild.textContent : 'x') : c.className + '-'; seen[k] = (seen[k] || 0) + 1; c._k = k + seen[k]; c.classList.add('fi'); c.style.minHeight = ''; });
    var tight = function(c){ return c.scrollWidth > c.clientWidth + 1 || [].some.call(c.querySelectorAll('.scroll,.in,table'), function(x){ return x.scrollWidth > x.clientWidth + 1 || (x.tagName === 'TABLE' && x.offsetWidth > c.clientWidth + 1); }); };
    // 每一块在每种宽度下有多高、放不放得下，先全部量好；之后只是计算，不再动画面
    for (var s = n; s > 0; s--) {
      L.forEach(function(c){ c.style.width = wide(s) + 'px'; }); H[s] = L.map(function(c){ return c.offsetHeight; });
      L.forEach(function(c, i){ if (s === n) { can[i][n] = 1; return; } if (!isc[i] || cards < 2) return;
        var hot = c.querySelector('.p-bad,.ln i.bad,.prob .bad'), lim = H[n][i] * (hot ? 1.2 : 1.45) + (hot ? 60 : 90); can[i][s] = !tight(c) && H[s][i] <= lim; });
    }
    function pack(span, keep){
      var S = span.slice(), P = [], bot = [], q = L.map(function(_, i){ return i; }), k; for (k = 0; k < n; k++) bot[k] = 0;
      var top = function(c, w){ return Math.max.apply(0, bot.slice(c, c + w)); };
      var spot = function(i){ var o = keep && old[L[i]._k], b = null; for (var c = 0; c + S[i] <= n; c++) { var y = top(c, S[i]) - (o && o.c === c ? 60 : 0); if (!b || y < b.y - 1) b = {c: c, y: y}; } b.y = top(b.c, S[i]); return b; };
      while (q.length) {
        var i = q.shift(), p = spot(i), hole = S[i] > 1 ? p.y - Math.min.apply(0, bot.slice(p.c, p.c + S[i])) : 0;
        if (hole > 150) for (k = 0; k < Math.min(5, q.length) && isc[q[k]]; k++) if (S[q[k]] < S[i] && H[S[q[k]]][q[k]] <= hole + 40) { var z = q.splice(k, 1)[0]; q.unshift(i); i = z; p = spot(i); break; }
        P[i] = {c: p.c, y: p.y, h: H[S[i]][i]}; for (k = p.c; k < p.c + S[i]; k++) bot[k] = p.y + P[i].h + G;
      }
      var end = Math.max.apply(0, bot), waste = 0;
      // 左右整段没有别的东西就加宽；下面空一点就拉长，整排对齐
      L.forEach(function(_, i){ if (!isc[i]) return; var a = P[i].c, b = a + S[i], y0 = P[i].y, y1 = y0 + P[i].h;
        var free = function(k){ return k >= 0 && k < n && !L.some(function(_, j){ return j !== i && P[j].c <= k && k < P[j].c + S[j] && P[j].y < y1 + G && P[j].y + P[j].h + G > y0; }); };
        while (free(b)) b++; while (free(a - 1)) a--; if (b - a > S[i] && H[b - a][i] <= P[i].h + 1) { S[i] = b - a; P[i].c = a; } });
      L.forEach(function(_, i){ var y1 = P[i].y + P[i].h + G, nx = end; L.forEach(function(_, j){ if (j !== i && P[j].y >= y1 - 1 && P[j].c < P[i].c + S[i] && P[i].c < P[j].c + S[j]) nx = Math.min(nx, P[j].y); });
        var gap = nx - y1; if (gap > 1 && isc[i] && gap <= Math.max(200, P[i].h * .5)) P[i].h += gap, waste += gap * S[i] * .3; });
      var used = 0; L.forEach(function(_, i){ used += (P[i].h + G) * S[i]; }); waste += Math.max(0, end * n - used);
      return {S: S, P: P, end: end, cost: end * n + waste * 1.5};
    }
    // 试不同的宽度组合，留下最短、空位最少的那个
    function search(start){ var S = start, b = pack(S), k = 0, go = 1; while (go && k++ < 12) { go = 0; var win = null; L.forEach(function(_, i){ for (var s = 1; s <= n; s++) if (can[i][s] && s !== S[i]) { var t = S.slice(); t[i] = s; var r = pack(t); if (r.cost < (win || b).cost - 20) win = {cost: r.cost, r: r, t: t}; } }); if (win) { S = win.t; b = win.r; go = 1; } } b.ask = S; return b; }
    var least = can.map(function(a){ for (var s = 1; s <= n; s++) if (a[s]) return s; return n; }), A = search(least), B = search(L.map(function(){ return n; })), best = B.cost < A.cost - 20 ? B : A;
    // 自动更新后尽量不动：旧的排法还放得下、没有差很多，就留着
    if (Object.keys(old).length) { var os = L.map(function(c, i){ var o = old[c._k]; return o && can[i][o.s] ? o.s : isc[i] && cards > 1 ? best.ask[i] : n; }), C = pack(os, 1); C.ask = os; if (C.cost < best.cost * 1.2) best = C; }
    var at = {}; L.forEach(function(c, i){ var p = best.P[i]; c.style.width = wide(best.S[i]) + 'px'; c.style.left = p.c * (cw + G) + 'px'; c.style.top = p.y + 'px'; if (isc[i]) c.style.minHeight = p.h + 'px'; at[c._k] = {c: p.c, s: best.ask[i]}; });
    box.style.height = Math.max(0, best.end - G) + 16 + 'px'; was = {key: key, at: at};
    if (ro) { ro.disconnect(); L.forEach(function(c){ ro.observe(c); }); ro.observe(box); }
  }
  function tv0(){ return d.body.classList.contains('tv'); }
  function undo(){ box.classList.remove('fit'); box.style.height = ''; items(box, []).forEach(function(c){ c.classList.remove('fi'); c.style.width = c.style.left = c.style.top = c.style.minHeight = ''; }); was = {}; }
  if (box) {
    // 内容变了（更新、展开、筛选）才重排；量到的大小没变就不动
    var sig = '', mark = function(){ return box.clientWidth + '|' + [].map.call(box.querySelectorAll('.fi'), function(c){ return c.offsetHeight; }).join(','); }, run = function(){ fit(); sig = mark(); };
    if (window.ResizeObserver) ro = new ResizeObserver(function(){ if (!busy) { busy = 1; requestAnimationFrame(function(){ busy = 0; if (mark() !== sig) run(); }); } });
    run(); new MutationObserver(function(){ run(); }).observe(box, {childList: true}); addEventListener('resize', function(){ run(); }); d.addEventListener('fullscreenchange', function(){ setTimeout(run, 60); });
    if (d.fonts && d.fonts.ready) d.fonts.ready.then(run);
  }
  var ck = d.getElementById('clock'); if (ck) { var z = +ck.dataset.off, tick = function(){ var t = new Date(Date.now() + z * 1000).toISOString(); ck.firstChild.nodeValue = t.slice(11, 19); }; tick(); setInterval(tick, 1000); }
  var dlg = d.getElementById('cmd'), inp = dlg && dlg.querySelector('input'), ul = dlg && dlg.querySelector('ul'), all = null, sel = 0, hits = [];
  // 打错字也找得到：4 个字以上容许错 1 个，8 个字以上容许错 2 个；IP 和数字不猜
  function dist(a, b, m){ if (Math.abs(a.length - b.length) > m) return m + 1; var p = [], c, i, j, q = null; for (j = 0; j <= b.length; j++) p[j] = j;
    for (i = 1; i <= a.length; i++) { c = [i]; for (j = 1; j <= b.length; j++) { c[j] = Math.min(p[j] + 1, c[j-1] + 1, p[j-1] + (a[i-1] === b[j-1] ? 0 : 1)); if (q && i > 1 && j > 1 && a[i-1] === b[j-2] && a[i-2] === b[j-1]) c[j] = Math.min(c[j], q[j-2] + 1); } q = p; p = c; } return p[b.length]; }
  window.blNear = function(w, s){ if (s.indexOf(w) >= 0) return true; var x = w.replace(/[^a-z0-9]/g, ''); if (x.length > 2 && s.replace(/[^a-z0-9 ]/g, '').indexOf(x) >= 0) return true; if (w.length < 4 || /^[\d.:]+$/.test(w)) return false; var m = w.length > 7 ? 2 : 1;
    return s.split(/[^a-z0-9]+/).concat(s.split(/\s+/)).some(function(k){ return dist(w, k, m) <= m || (k.length > w.length && dist(w, k.slice(0, w.length), 1) <= 1); }); };
  function draw(){
    var w = inp.value.trim().toLowerCase().split(/\s+/).filter(Boolean), txt = function(x){ return (x[0] + ' ' + x[1]).toLowerCase(); };
    hits = (all || []).filter(function(x){ var s = txt(x); return w.every(function(k){ return s.indexOf(k) >= 0; }); });
    if (!hits.length && w.length) hits = (all || []).filter(function(x){ var s = txt(x); return w.every(function(k){ return window.blNear(k, s); }); });
    hits = hits.slice(0, 40);
    sel = Math.min(sel, Math.max(0, hits.length - 1)); ul.textContent = '';
    hits.forEach(function(x, i){ var li = d.createElement('li'), a = d.createElement('span'), b = d.createElement('small'); a.textContent = x[0]; b.textContent = x[1]; li.appendChild(a); li.appendChild(b);
      li.setAttribute('role', 'option'); li.setAttribute('aria-selected', String(i === sel)); li.addEventListener('click', function(){ location.href = x[2]; }); ul.appendChild(li); if (i === sel) li.scrollIntoView({block: 'nearest'}); });
    if (!hits.length) { var n = d.createElement('li'); n.textContent = all ? 'No match' : 'Loading'; ul.appendChild(n); }
  }
  function open(){ if (!dlg || dlg.open) return; dlg.showModal(); inp.value = ''; sel = 0; draw(); if (!all) fetch('/search.json', {credentials: 'same-origin'}).then(function(r){ return r.json(); }).then(function(j){ all = j; draw(); }).catch(function(){}); }
  if (dlg) {
    d.getElementById('find').addEventListener('click', open);
    inp.addEventListener('input', function(){ sel = 0; draw(); });
    dlg.addEventListener('click', function(e){ if (e.target === dlg) dlg.close(); });
    inp.addEventListener('keydown', function(e){
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); sel = Math.max(0, Math.min(hits.length - 1, sel + (e.key === 'ArrowDown' ? 1 : -1))); draw(); }
      if (e.key === 'Enter') { e.preventDefault(); if (hits[sel]) location.href = hits[sel][2]; } });
  }
  var G = {o: '/', t: '/targets', d: '/domains', e: '/email', u: '/uptime', i: '/incidents', h: '/health', w: '/dashboard', s: '/settings', a: '/analysis'}, go = 0;
  d.addEventListener('keydown', function(e){
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); open(); return; }
    if (e.ctrlKey || e.metaKey || e.altKey || /INPUT|SELECT|TEXTAREA/.test(e.target.tagName) || (dlg && dlg.open)) return;
    var q = d.getElementById('q');
    if (e.key === '/') { e.preventDefault(); if (q) q.focus(); else open(); }
    else if (e.key === '?') open();
    else if (Date.now() - go < 1200 && G[e.key]) location.href = G[e.key];
    else if (e.key === 'g') go = Date.now();
    else if (e.key === 'l') theme();
  });
})();
"""


def theme():
    return getattr(REQ, "theme", "dark")


# 菜单放不下就把后面的收进 More，永远一行。现在这一页一定留在外面。没有脚本的页面照旧换行
FIT = ("(function(){var n=document.querySelector('.bar-top nav'),m=n&&n.querySelector('.more');if(!m)return;var b=m.firstChild,p=m.lastChild,A=[].slice.call(n.children,0,-1),w=0;"
       "function over(){return n.scrollWidth>n.clientWidth+1}function shut(){p.hidden=true;b.setAttribute('aria-expanded','false')}"
       "function fit(){if(n.clientWidth===w)return;w=n.clientWidth;shut();m.hidden=true;n.classList.add('one');A.forEach(function(a){n.insertBefore(a,m)});if(!over())return;m.hidden=false;"
       "for(var i=A.length-1;i>0&&over();i--)if(!A[i].classList.contains('on'))p.insertBefore(A[i],p.firstChild)}"
       "b.addEventListener('click',function(){p.hidden=!p.hidden;b.setAttribute('aria-expanded',String(!p.hidden))});"
       "document.addEventListener('click',function(e){if(!m.contains(e.target))shut()});document.addEventListener('keydown',function(e){if(e.key==='Escape'&&!p.hidden){shut();b.focus()}});"
       "fit();if(window.ResizeObserver)new ResizeObserver(fit).observe(n);else addEventListener('resize',fit);if(document.fonts&&document.fonts.ready)document.fonts.ready.then(function(){w=0;fit()})})()")


def sub(tabs, on):
    """一组里面的分页"""
    return '<nav class="sub" aria-label="In this section">' + "".join(f'<a href="{u}"{" class=on aria-current=page" if u == on else ""}>{n}</a>' for u, n in tabs) + "</nav>" if len(tabs) > 1 else ""


def top(nav, on, user, csrf, js, live, noc=False, here=""):
    """here = 这一页属于哪一组。live = (级别, 文字)。js = 这一页的 nonce；没有的页面不放需要脚本的按钮"""
    e = html.escape
    links = "".join(f'<a href="{u}"{" class=on" + (" aria-current=page" if u == on else "") if u == (here or on) or on == "/screen" and u == "/" else ""}>{n}</a>' for u, n in nav)
    more = '<span class="more" hidden><button type="button" aria-expanded="false" aria-controls="morel">More</button><span class="mm" id="morel" hidden></span></span>' if js and nav else ""
    btn = (('' if noc else f'<button class="ib" id="find" type="button" aria-label="Search">{ICON["search"]}<span class="tx">Search</span><kbd>Ctrl K</kbd></button>')
           + f'<button class="ib" id="theme" type="button" aria-label="Switch light or dark" title="Switch light or dark">{ICON["theme"]}</button>') if js else ""
    if js and on in ("/dashboard", "/screen"):
        btn += ('<button class="ib" id="snd" type="button" aria-pressed="false" title="Beep on this screen when a new critical problem appears">Sound off</button>'
                '<button class="ib" id="full" type="button">Full screen</button>')
    return (f'<div class="bar-top"><div class="in1"><a class="logo" href="/">{ICON["logo"]}NOC Monitoring</a><nav aria-label="Pages">{links}{more}</nav><div class="act">'
            + (f'<a class="ib" href="{"/" if on == "/screen" else "/screen"}">{"Problem list" if on == "/screen" else "Big screen"}</a>' if noc else f'<a class="ib big" href="{"/" if on == "/screen" else "/screen"}">{"Overview" if on == "/screen" else "Big screen"}</a>' if on in ("/", "/dashboard", "/screen") else '') +
            f'<a class="pulse {live[0]}" href="{"/" if noc else "/health"}" title="{e(live[1])}"><i></i><span class="tx">{e(live[1])}</span></a>{btn}'
            f'<form method="post" action="/logout"><input type="hidden" name="csrf" value="{e(csrf, quote=True)}"><button class="ib" title="Signed in as {e(user, quote=True)}">Sign out</button></form></div></div></div>' + (f'<script nonce="{e(js, quote=True)}">{FIT}</script>' if more else ""))


PALETTE = ('<dialog class="cmd" id="cmd" aria-label="Search"><input type="text" placeholder="Go to an address, domain or page" aria-label="Search" autocomplete="off" spellcheck="false">'
           '<ul role="listbox"></ul><p><kbd>Enter</kbd> open &nbsp; <kbd>/</kbd> filter this page &nbsp; <kbd>g</kbd> then <kbd>o a t d e u i h s w</kbd> go to a page &nbsp; <kbd>l</kbd> light or dark</p></dialog>')


def gauge(pct, kind="ok", text=None):
    """圆环仪表。pct = 0–100 或 None（没有数据）"""
    r, c = 40, 2 * math.pi * 40
    p = 0 if pct is None else max(0, min(100, pct))
    t = text if text is not None else ("–" if pct is None else (f"{int(p * 10) / 10:g}%"))
    return (f'<svg class="gauge" viewBox="0 0 100 100" role="img" aria-label="{html.escape(t)}"><g transform="rotate(-90 50 50)"><circle class="t" cx="50" cy="50" r="{r}"/>'
            + (f'<circle class="v {kind}" cx="50" cy="50" r="{r}" stroke-dasharray="{c * max(p, 1.5) / 100:.1f} {c:.1f}"/>' if pct is not None else "")
            + f'</g><text x="50" y="57">{html.escape(t)}</text></svg>')


def spark(vals, label=""):
    """小折线图。None = 没数据，线在那里断开"""
    v = [x for x in vals if x is not None]
    if len(v) < 2:
        return ""
    hi, n, segs, cur = max(v) or 1, len(vals) - 1, [], []
    for i, x in enumerate(vals):
        if x is None:
            segs, cur = segs + [cur], []
        else:
            cur.append((i / n * 200, 42 - x / hi * 38))
    segs = [s for s in segs + [cur] if len(s) > 1]
    ln = lambda s: "M" + " L".join(f"{a:.1f} {b:.1f}" for a, b in s)               # noqa: E731
    return (f'<svg class="spark" viewBox="0 0 200 46" preserveAspectRatio="none" role="img" aria-label="{html.escape(label)}"><title>{html.escape(label)}</title>'
            + "".join(f'<path class="a" d="{ln(s)} L{s[-1][0]:.1f} 46 L{s[0][0]:.1f} 46 Z"/><path class="l" d="{ln(s)}"/>' for s in segs) + "</svg>")
