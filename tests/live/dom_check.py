"""Live L14 DOM proof, run under the configured sign-in interpreter.

    <interpreter> -I dom_check.py SPEC.json

SPEC holds the CDP endpoint, the live-view attach script, the gh-img
config path (for the session source), the repository, the media URLs and
the pages to check, plus output and capture paths. The session cookie is
fetched through the configured source and added to an off-the-record
context with gh_img.signin.seed_context; it never reaches disk or output.

Each attachment is opened as a top-level same-site navigation, so Chrome
builds its own image or media document; the check reads img.naturalWidth,
or video.videoWidth after loadedmetadata. Issue and PR pages are checked
for their embedded media. The live view is attached before the first
navigation and detached in finally.
"""

import importlib.util
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(__file__))))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from gh_img import config as C  # noqa: E402
from gh_img import secret_sources  # noqa: E402
from gh_img.signin import seed_context  # noqa: E402
from gh_img.signin.flow import FrameGuard, PlaywrightDriver  # noqa: E402
from gh_img.transport import disable_core_dumps  # noqa: E402

NAME = "gh-img-domcheck"

IMG_JS = """() => new Promise((res) => {
  const i = document.querySelector('img');
  if (!i) return res({ok: false, why: 'no img element'});
  const done = () => res({ok: i.naturalWidth > 0, w: i.naturalWidth, h: i.naturalHeight});
  if (i.complete) return done();
  i.addEventListener('load', done); i.addEventListener('error', () => res({ok: false, why: 'error'}));
  setTimeout(() => res({ok: false, why: 'timeout'}), 20000);
})"""

VIDEO_JS = """() => new Promise((res) => {
  const v = document.querySelector('video');
  if (!v) return res({ok: false, why: 'no video element'});
  const done = () => res({ok: v.videoWidth > 0, w: v.videoWidth, h: v.videoHeight, ready: v.readyState});
  if (v.readyState >= 1) return done();
  v.preload = 'metadata'; v.muted = true;
  v.addEventListener('loadedmetadata', done);
  v.addEventListener('error', () => res({ok: false, why: 'error', code: v.error && v.error.code}));
  try { v.load(); } catch (e) {}
  setTimeout(() => res({ok: false, why: 'timeout', ready: v.readyState}), 30000);
})"""

INJECT_JS = """([url, kind]) => new Promise((res) => {
  const el = document.createElement(kind === 'image' ? 'img' : 'video');
  el.setAttribute('data-gh-img-check', '1');
  const fin = (x) => { res(x); };
  if (kind === 'image') {
    el.addEventListener('load', () => fin({ok: el.naturalWidth > 0, w: el.naturalWidth, h: el.naturalHeight, how: 'injected img'}));
    el.addEventListener('error', () => fin({ok: false, why: 'error', how: 'injected img'}));
  } else {
    el.preload = 'metadata'; el.muted = true;
    el.addEventListener('loadedmetadata', () => fin({ok: el.videoWidth > 0, w: el.videoWidth, h: el.videoHeight, how: 'injected video'}));
    el.addEventListener('error', () => fin({ok: false, why: 'error', code: el.error && el.error.code, how: 'injected video'}));
  }
  document.body.appendChild(el);
  el.src = url;
  setTimeout(() => fin({ok: false, why: 'timeout', how: 'injected ' + kind}), 30000);
})"""

PAGE_JS = """() => new Promise((res) => {
  const imgs = Array.from(document.querySelectorAll('.markdown-body img, .comment-body img'))
    .filter(i => /user-attachments|private-user-images|camo/.test(i.src));
  const vids = Array.from(document.querySelectorAll('.markdown-body video, .comment-body video'));
  vids.forEach(v => { v.preload = 'metadata'; v.muted = true; try { v.load(); } catch (e) {} });
  const settle = () => {
    const iok = imgs.map(i => i.complete && i.naturalWidth > 0);
    const vok = vids.map(v => v.readyState >= 1 && v.videoWidth > 0);
    return {images: imgs.length, videos: vids.length, images_ok: iok.filter(Boolean).length, videos_ok: vok.filter(Boolean).length};
  };
  let n = 0;
  const tick = () => { const s = settle(); n += 1;
    if ((s.images_ok === s.images && s.videos_ok === s.videos) || n > 40) return res(s);
    setTimeout(tick, 500); };
  tick();
})"""


def load_attach(path):
    spec = importlib.util.spec_from_file_location("live_view_for_domcheck", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main(spec_path):
    disable_core_dumps()
    for k in ("SSLKEYLOGFILE", "DEBUG", "PWDEBUG"):
        os.environ.pop(k, None)
    with open(spec_path) as fh:
        spec = json.load(fh)
    cfg = C.load(spec["config"])
    secret = secret_sources.source_from_config(cfg).fetch("session")
    live = load_attach(spec["attach_script"])
    from playwright.sync_api import sync_playwright
    out = {"media": [], "pages": [], "frames": None}
    with sync_playwright() as pw:
        browser = pw.chromium.connect_over_cdp(spec["cdp"], timeout=30000)
        context = browser.new_context()
        guard = None
        try:
            seed_context(context, secret)
            page = context.new_page()
            page.set_default_timeout(1500)
            drv = PlaywrightDriver(page, context)
            before = set(vars(page))
            raw = live.attach(page, NAME)
            guard = FrameGuard(drv, raw)
            page.wait_for_timeout = guard.wait_for_timeout_ms
            for attr in set(vars(page)) - before:
                if attr != "wait_for_timeout" and callable(getattr(page, attr, None)):
                    setattr(page, attr, guard.safe_frame)

            def visit(url):
                page.goto(url, wait_until="commit", timeout=30000)
                guard.wait(20.0, until=lambda: drv.wait_slice(1.5))
            repo_page = "https://github.com/%s" % spec["repo"]
            visit(repo_page)
            for m in spec["media"]:
                try:
                    res = page.evaluate(INJECT_JS, [m["url"], m["kind"]])
                except Exception as e:
                    res = {"ok": False, "why": type(e).__name__, "how": "injected"}
                if not res.get("ok") and m["kind"] == "image":
                    try:
                        visit(m["url"])
                        res = page.evaluate(IMG_JS)
                        res["how"] = "top-level image document"
                    except Exception as e:
                        res = {"ok": False, "why": type(e).__name__, "how": "top-level image document"}
                    visit(repo_page)
                res.update({"url": m["url"], "kind": m["kind"]})
                out["media"].append(res)
                guard.safe_frame()
            for pg in spec["pages"]:
                try:
                    visit(pg["url"])
                    guard.wait(3.0)
                    res = page.evaluate(PAGE_JS)
                    res["ok"] = (res["images"] + res["videos"]) > 0 and res["images_ok"] == res["images"] and res["videos_ok"] == res["videos"]
                    if pg.get("capture"):
                        guard.safe_frame()
                        page.screenshot(path=spec["capture"], full_page=True, timeout=20000)
                        res["captured"] = True
                except Exception as e:
                    res = {"ok": False, "why": type(e).__name__}
                res["url"] = pg["url"]
                out["pages"].append(res)
            out["frames"] = {"taken": guard.taken, "skipped": guard.skipped}
        finally:
            try:
                live.detach(NAME)
            except Exception:
                pass
            try:
                context.close()
            except Exception:
                pass
            try:
                browser.close()
            except Exception:
                pass
    with open(spec["out"], "w") as fh:
        json.dump(out, fh, indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
