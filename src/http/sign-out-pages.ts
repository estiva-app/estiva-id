/**
 * The two pages of ours a sign-out passes through (LEAFO-12; SPEC §4.4).
 *
 * The tab goes `/logout` → an app's signed-out page → `/logout/next` → the next app's → … → the address the sign-out
 * asked to end on. Ours are pages and not redirects, because each app clears only when Estiva ID sent the tab: after a
 * redirect a browser still names the app before it as the sender.
 *
 * What is left to visit is kept in this tab's `sessionStorage`, which only this origin reads or writes, so nobody
 * else can add a stop or change where it ends.
 *
 * Nothing holds the person: an app is asked first whether its page is there, one that stops answering is left after
 * `STEP_MS`, and after `TOTAL_MS` the rest are left. An app passed over clears at its next open.
 *
 * why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/signing-out-clears-what-every-app-keeps-on-that-computer-what-you-read-and-what-you-typed.md
 */

/** The channel Estiva ID's pages and its signer frames share on a browser (`web/src/deviceKey.ts`, `CHANNEL`). */
export const DEVICE_KEY_CHANNEL = 'estiva-device-key'
/** Where that key is kept, and the note that it is (`web/src/deviceKey.ts`: `DB`, `STORE`, `WITNESS`). */
export const DEVICE_KEY_DB = 'estiva-device-key'
export const DEVICE_KEY_STORE = 'key'
export const DEVICE_KEY_NOTE = 'estiva.deviceKey.kept'

/** The `<meta>` an app's signed-out page carries (`@estiva-app/identity`, `SIGNED_OUT_PAGE_MARKER`). */
export const SIGNED_OUT_PAGE_MARKER = 'signed-out-page'

/** How long the apps have, all at once, to show their page is there. */
export const ASK_MS = 800
/** How long one app may take, from being sent the tab to showing its page. */
export const STEP_MS = 1000
/** How long the whole sign-out may take. */
export const TOTAL_MS = 3000
/** No app is started with less than this left: a page may hold the tab 500 ms, and it has to load. */
const LEAST_MS = 700
/** Blank until the sign-out has taken this long: a quick one would only flash. */
const WORDS_AFTER_MS = 1000

const STATE_KEY = 'estiva-id.sign-out'

/** As a script literal: no "</script>" can end the script early. */
const literal = (value: unknown) => JSON.stringify(value).replace(/</g, '\\u003c')
const attribute = (value: string) =>
  value.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;')

/** Goes to the next app, or to the end. Shared by both pages. */
const GO = `
var KEY=${literal(STATE_KEY)};
function read(){try{return JSON.parse(sessionStorage.getItem(KEY))}catch(e){return null}}
function go(){
  var s=read();
  if(!s){location.replace('/');return}
  var page=Date.now()+${LEAST_MS}<s.until?s.left.shift():undefined;
  if(!page){sessionStorage.removeItem(KEY);location.replace(s.end);return}
  sessionStorage.setItem(KEY,JSON.stringify(s));
  location.replace(page);
  setTimeout(go,Math.max(0,Math.min(${STEP_MS},s.until-Date.now())));
}
var begun=read();
setTimeout(function(){document.body.textContent='Signing out\\u2026'},begun?Math.max(0,begun.until-${TOTAL_MS - WORDS_AFTER_MS}-Date.now()):${WORDS_AFTER_MS});
`

function page(script: string, noScript = ''): string {
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><meta name="referrer" content="strict-origin"><title>Signing out</title>
<style>:root{color-scheme:light dark}body{font:15px system-ui,sans-serif;display:grid;place-items:center;min-height:90vh;margin:0}</style>${noScript}</head><body>
<script>${script}</script>
</body></html>`
}

/** Empties the store the opened key is in, and tells its signers. Safari ignores `Clear-Site-Data`. */
const FORGET_KEY = `new Promise(function(done){
  setTimeout(done,${ASK_MS});
  localStorage.removeItem(${literal(DEVICE_KEY_NOTE)});
  var open=indexedDB.open(${literal(DEVICE_KEY_DB)},1);
  open.onupgradeneeded=function(){open.result.createObjectStore(${literal(DEVICE_KEY_STORE)})};
  open.onerror=done;
  open.onsuccess=function(){
    var all=open.result.transaction(${literal(DEVICE_KEY_STORE)},'readwrite');
    all.objectStore(${literal(DEVICE_KEY_STORE)}).clear();
    all.oncomplete=all.onabort=function(){open.result.close();done()};
  };
}).catch(function(){}).then(function(){
  try{var c=new BroadcastChannel(${literal(DEVICE_KEY_CHANNEL)});c.postMessage('changed');c.close()}catch(e){}
})`

export interface SignOutPass {
  /** The apps' signed-out pages, from `loadPagesToClear`. */
  pages: string[]
  /** Where the sign-out ends: already checked as the app's registered address, or a path of ours. */
  end: string
  /**
   * Wipe the key opened on this browser, then tell its signers, so the person's open app tabs show their sign-in
   * screen at once rather than at the signer's next check (PEEKS-20).
   */
  forgetKey: boolean
}

/** The first page: asks every app at once for its signed-out page, then goes to the first that has one. */
export function signOutPage({ pages, end, forgetKey }: SignOutPass): string {
  const forget = forgetKey ? FORGET_KEY : 'Promise.resolve()'
  return page(
    `${GO}
var END=${literal(end)},until=Date.now()+${TOTAL_MS};
function asked(page){
  var stop=new AbortController();setTimeout(function(){stop.abort()},${ASK_MS});
  return fetch(page,{signal:stop.signal,credentials:'omit',cache:'no-store',redirect:'error'})
    .then(function(r){return r.ok?r.text():''})
    .then(function(t){return !!new DOMParser().parseFromString(t,'text/html').querySelector('meta[name="${SIGNED_OUT_PAGE_MARKER}"]')})
    .catch(function(){return false})
    .then(function(there){return there?page:null});
}
var forgotten=${forget};
Promise.all(${literal(pages)}.map(asked)).then(function(found){return forgotten.then(function(){return found})}).then(function(found){
  sessionStorage.setItem(KEY,JSON.stringify({left:found.filter(Boolean),end:END,until:until}));
  go();
}).catch(function(){location.replace(END)});`,
    `<noscript><meta http-equiv="refresh" content="0;url=${attribute(end)}"></noscript>`,
  )
}

/** Where every app sends the tab back to. Opened any other way, it goes to Estiva ID's own page. */
export function signOutNextPage(): string {
  return page(`${GO}try{go()}catch(e){location.replace('/')}`)
}

/**
 * Stands in once for a page opened after a sign-out that could not reach us: wipes the key opened on this browser, then
 * loads the page that was asked for. By reloading, so no address is written into it.
 */
export function forgetKeyPage(): string {
  return page(
    `setTimeout(function(){location.reload()},${TOTAL_MS});
${FORGET_KEY}.then(function(){location.reload()});`,
    '<noscript><meta http-equiv="refresh" content="0"></noscript>',
  )
}
