;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.web
  "The pages for humans, rendered on the server: saved pages, ad-hoc views of
   any selector, entries with their standing and history, the labels in use,
   and forms to write, revise and observe.

   Without an OIDC login the server listens on 127.0.0.1 only and writes
   as KAJERO_ACTOR, signed with KAJERO_KEY, so an edit made in the browser
   is a record of the local human like any other; every form carries a
   token minted when the server starts.

   With an OIDC login (kajero.auth) every page and EDN read needs a
   session, the server may listen beyond loopback (kajero.network), every
   form carries its session's CSRF token, and a write is still signed by
   KAJERO_ACTOR with KAJERO_KEY but carries the logged-in person's actor
   as :for, attested by the server. Either way a request a browser marks
   as cross-site is refused, so another web page can not write into the
   notebook through the visitor's browser."
  (:require [briko.http.server :as server]
            [briko.loopback :as loopback]
            [clojure.string :as str]
            [hiccup2.core :as h]
            [kajero.auth :as auth]
            [kajero.checkpoint :as checkpoint]
            [kajero.core :as k]
            [kajero.data :as data]
            [kajero.jwt :as jwt]
            [kajero.limits :as limits]
            [kajero.log :as log]
            [kajero.mcp :as mcp]
            [kajero.metrics :as metrics]
            [kajero.network :as network]
            [kajero.ops :as ops]
            [kajero.print :as kp]
            [kajero.provenance :as provenance]
            [kajero.skills :as skills]
            [kajero.tls :as tls]
            [kajero.tokens :as tokens])
  (:import (com.sun.net.httpserver HttpExchange HttpHandler HttpServer HttpsServer)
           (java.net InetAddress InetSocketAddress URLDecoder URLEncoder)
           (java.nio.charset StandardCharsets)
           (java.security SecureRandom)
           (java.util HexFormat)
           (java.util.concurrent Executors)
           (org.commonmark.ext.gfm.tables TablesExtension)
           (org.commonmark.ext.task.list.items TaskListItemsExtension)
           (org.commonmark.parser Parser)
           (org.commonmark.renderer.html HtmlRenderer)))

;; --------------------------------------------------------------- markdown

(def ^:private extensions [(TablesExtension/create) (TaskListItemsExtension/create)])
(def ^:private ^Parser parser (.build (.extensions (Parser/builder) extensions)))
(def ^:private ^HtmlRenderer renderer
  (-> (HtmlRenderer/builder) (.extensions extensions) (.escapeHtml true) (.sanitizeUrls true) .build))

(defn markdown
  "Markdown as HTML, with GFM tables and task list items as disabled
   checkboxes; raw HTML in the source is escaped, unsafe URLs dropped."
  [s]
  (h/raw (.render renderer (.parse parser (or s "")))))

;; ------------------------------------------------------------------ style

(def ^:private css "
:root{--paper:#f5f0e6;--card:#fffdf8;--ink:#2a2723;--muted:#6f675c;--rule:#e4dccd;
--margin:#d9534f33;--accent:#2f5d8a;--accent-ink:#fff;--held:#2e7d4f;--failed:#b3261e;--stale:#a26a00;
--chip:#efe7d8;--shadow:0 1px 0 #0000000d,0 8px 24px -16px #0000002e;color-scheme:light}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){--paper:#121418;--card:#1a1d23;--ink:#e9e4da;
--muted:#9a9387;--rule:#2b2f37;--margin:#e0605a40;--accent:#8fb8e8;--accent-ink:#0d1117;--held:#6cc58f;
--failed:#ff8a80;--stale:#e3b45a;--chip:#252a33;--shadow:0 1px 0 #ffffff08,0 12px 28px -18px #000000cc;color-scheme:dark}}
:root[data-theme=dark]{--paper:#121418;--card:#1a1d23;--ink:#e9e4da;--muted:#9a9387;--rule:#2b2f37;
--margin:#e0605a40;--accent:#8fb8e8;--accent-ink:#0d1117;--held:#6cc58f;--failed:#ff8a80;--stale:#e3b45a;
--chip:#252a33;--shadow:0 1px 0 #ffffff08,0 12px 28px -18px #000000cc;color-scheme:dark}
*{box-sizing:border-box}
body{margin:0;background:var(--paper);color:var(--ink);
font:16px/1.6 'Iowan Old Style','Charter','Palatino Linotype',ui-serif,Georgia,serif}
a{color:var(--accent);text-decoration-thickness:1px;text-underline-offset:3px}
code,pre,.mono,input,textarea,select,button{font-family:ui-monospace,'SF Mono','JetBrains Mono',Menlo,monospace}
code{font-size:.88em;background:var(--chip);padding:.1em .35em;border-radius:4px}
pre{background:var(--chip);padding:1rem;border-radius:8px;overflow-x:auto;font-size:.85rem}
pre code{background:none;padding:0}
header.top{position:sticky;top:0;z-index:5;backdrop-filter:blur(10px);
background:color-mix(in srgb,var(--paper) 82%,transparent);border-bottom:1px solid var(--rule)}
.bar{max-width:1080px;margin:0 auto;padding:.7rem 1rem;display:flex;gap:1rem;align-items:center;flex-wrap:wrap}
.brand{font-size:1.45rem;font-weight:700;letter-spacing:.01em;color:var(--ink);text-decoration:none;
display:flex;align-items:center;gap:.45rem}
.brand svg{width:26px;height:26px}
nav{display:flex;gap:.9rem;font-size:.95rem}
nav a{color:var(--muted);text-decoration:none}nav a:hover{color:var(--ink)}
form.search{flex:1;min-width:220px;display:flex}
form.search input{width:100%;padding:.5rem .75rem;border:1px solid var(--rule);border-radius:8px;
background:var(--card);color:var(--ink);font-size:.85rem}
button.theme{border:1px solid var(--rule);background:var(--card);color:var(--ink);border-radius:8px;
padding:.35rem .5rem;cursor:pointer;line-height:0}
button.theme svg{width:18px;height:18px}
main{max-width:1080px;margin:0 auto;padding:1.5rem 1rem 4rem}
h1{font-size:2.1rem;line-height:1.15;margin:.2rem 0 .6rem;font-weight:700}
h2{font-size:1.3rem;margin:2rem 0 .7rem}
.lead{color:var(--muted);margin-top:0}
.grid{display:grid;gap:1rem;grid-template-columns:repeat(auto-fill,minmax(260px,1fr))}
.card{background:var(--card);border:1px solid var(--rule);border-radius:12px;padding:1rem 1.1rem;
box-shadow:var(--shadow);position:relative}
.sheet{background:var(--card);border:1px solid var(--rule);border-radius:14px;box-shadow:var(--shadow);
padding:1.4rem 1.6rem 1.4rem 2.6rem;position:relative;
background-image:linear-gradient(90deg,transparent 1.55rem,var(--margin) 1.55rem,var(--margin) calc(1.55rem + 2px),transparent calc(1.55rem + 2px))}
.sheet+.sheet{margin-top:1.1rem}
.sheet h3{margin:0 0 .3rem;font-size:1.25rem}
.sheet h3 a{color:var(--ink);text-decoration:none}.sheet h3 a:hover{text-decoration:underline}
.body>:first-child{margin-top:.4rem}.body table{border-collapse:collapse;margin:.6rem 0}
.body th,.body td{border:1px solid var(--rule);padding:.3rem .6rem}
.chips{display:flex;flex-wrap:wrap;gap:.35rem;margin:.3rem 0}
.chip{font:12px/1.2 ui-monospace,Menlo,monospace;background:var(--chip);color:var(--ink);
padding:.25rem .5rem;border-radius:999px;text-decoration:none;border:1px solid transparent}
.chip:hover{border-color:var(--rule)}.chip b{color:var(--muted);font-weight:400}
.meta{color:var(--muted);font-size:.85rem}
.standing{display:flex;gap:.5rem;flex-wrap:wrap;margin:.5rem 0}
.badge{font:12px/1 ui-monospace,Menlo,monospace;padding:.3rem .55rem;border-radius:6px;
border:1px solid var(--rule);display:inline-flex;gap:.35rem;align-items:center}
.badge.held{color:var(--held)}.badge.failed,.badge.disputed{color:var(--failed);border-color:color-mix(in srgb,var(--failed) 45%,transparent)}
.badge.stale{color:var(--stale);border-color:color-mix(in srgb,var(--stale) 45%,transparent)}
.badge.unsigned{color:var(--muted)}.badge.bad-signature{color:var(--failed);border-color:color-mix(in srgb,var(--failed) 45%,transparent)}.badge.retired{color:var(--muted)}.retired{color:var(--muted)}
.group{margin-top:2rem}.group>h2{font-family:ui-monospace,Menlo,monospace;font-size:.9rem;
text-transform:uppercase;letter-spacing:.12em;color:var(--muted);border-bottom:1px solid var(--rule);padding-bottom:.4rem}
.row{display:flex;gap:1rem;flex-wrap:wrap;align-items:flex-start}
.row>*{flex:1;min-width:280px}
ol.timeline{list-style:none;padding:0;margin:0;border-left:2px solid var(--rule)}
ol.timeline li{padding:.2rem 0 .9rem 1rem;position:relative;font-size:.92rem}
ol.timeline li:before{content:'';position:absolute;left:-7px;top:.55rem;width:12px;height:12px;border-radius:50%;
background:var(--card);border:2px solid var(--muted)}
ol.timeline li.observation-held:before{border-color:var(--held)}
ol.timeline li.observation-failed:before{border-color:var(--failed)}
ol.timeline li.revision:before{border-color:var(--accent)}
form.stack{display:grid;gap:.7rem}
label.f{display:grid;gap:.25rem;font-size:.85rem;color:var(--muted)}
.f input,.f textarea,.f select{padding:.55rem .7rem;border:1px solid var(--rule);border-radius:8px;
background:var(--paper);color:var(--ink);font-size:.9rem}
.f textarea{min-height:12rem;line-height:1.5}
button.go{background:var(--accent);color:var(--accent-ink);border:0;border-radius:8px;padding:.55rem 1rem;
font-weight:600;cursor:pointer;justify-self:start}
button.go.failed{background:var(--failed)}button.go.held{background:var(--held)}
details>summary{cursor:pointer;color:var(--accent)}
.notice{border:1px solid color-mix(in srgb,var(--failed) 45%,transparent);color:var(--failed);
background:color-mix(in srgb,var(--failed) 8%,transparent);padding:.8rem 1rem;border-radius:10px}
.empty{color:var(--muted);font-style:italic}
.alert{border:1px solid color-mix(in srgb,var(--failed) 45%,transparent);border-radius:8px;padding:.6rem .9rem;margin:1rem 0}
.alert h2{color:var(--failed);margin-top:0}
.selector{font:13px ui-monospace,Menlo,monospace;color:var(--muted)}
.data{margin:.8rem 0;overflow-x:auto}
table.grid-data{border-collapse:collapse;width:100%;font:13px/1.45 ui-monospace,Menlo,monospace}
table.grid-data th{text-align:left;position:sticky;top:0;background:var(--chip);cursor:pointer;
user-select:none;white-space:nowrap}
table.grid-data th:after{content:' ↕';color:var(--muted);font-size:.8em}
table.grid-data th,table.grid-data td{border-bottom:1px solid var(--rule);padding:.4rem .7rem}
table.grid-data tr:hover td{background:color-mix(in srgb,var(--accent) 7%,transparent)}
table.grid-data td.num{text-align:right;font-variant-numeric:tabular-nums}
dl.data{display:grid;grid-template-columns:max-content 1fr;gap:.3rem 1rem;font-size:.92rem}
dl.data dt{font-family:ui-monospace,Menlo,monospace;color:var(--muted)}dl.data dd{margin:0}
.ticket{display:inline-flex;gap:.4rem;align-items:center;font:12px/1.2 ui-monospace,Menlo,monospace;
border:1px solid var(--rule);border-radius:6px;padding:.3rem .55rem;margin:.15rem .3rem .15rem 0}
.ticket .stage{color:var(--accent)}.ticket .problem{color:var(--failed)}.ticket .pending{color:var(--muted);font-style:italic}
.schema-note{font-size:.8rem;color:var(--muted)}
@media (max-width:640px){h1{font-size:1.7rem}.sheet{padding:1.1rem 1rem 1.1rem 2.2rem}}
")

(def ^:private theme-script
  "(function(){var k='kajero-theme',r=document.documentElement;
try{var t=localStorage.getItem(k);if(t)r.dataset.theme=t}catch(e){}
window.kajeroTheme=function(){var d=r.dataset.theme||(matchMedia('(prefers-color-scheme: dark)').matches?'dark':'light');
var n=d==='dark'?'light':'dark';r.dataset.theme=n;try{localStorage.setItem(k,n)}catch(e){}};
document.addEventListener('click',function(ev){var th=ev.target.closest('table.grid-data th');if(!th)return;
var t=th.closest('table'),i=[].indexOf.call(th.parentNode.children,th),b=t.tBodies[0],
asc=th.dataset.sort!=='asc';[].forEach.call(th.parentNode.children,function(c){delete c.dataset.sort});
th.dataset.sort=asc?'asc':'desc';var rows=[].slice.call(b.rows);rows.sort(function(x,y){
var a=x.cells[i].dataset.v,c=y.cells[i].dataset.v,na=parseFloat(a),nc=parseFloat(c);
var r=(!isNaN(na)&&!isNaN(nc))?na-nc:a.localeCompare(c);return asc?r:-r});rows.forEach(function(r){b.appendChild(r)})})})();")

(def ^:private logo
  [:svg {:viewBox "0 0 32 32" :fill "none" :stroke "currentColor" :stroke-width "2" :aria-hidden "true"}
   [:rect {:x "6" :y "3" :width "20" :height "26" :rx "3"}]
   [:path {:d "M11 3v26M15 10h7M15 15h7M15 20h4"}]])

(def ^:private theme-icon
  [:svg {:viewBox "0 0 24 24" :fill "none" :stroke "currentColor" :stroke-width "2" :aria-hidden "true"}
   [:path {:d "M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"}]])

;; ---------------------------------------------------------------- helpers

(def ^:dynamic *viewer*
  "The session of the person a page is rendered for, {:actor :csrf}, or
   nil without an OIDC login; the header then shows who is logged in and
   a logout button carrying the session's CSRF token."
  nil)

(defn- by
  "Who wrote a record: its actor, or the person it was written for and
   the actor that attests it."
  [actor for-actor]
  (if for-actor (str for-actor " (attested by " actor ")") actor))

(defn- enc
  "s URL-encoded as a query value."
  [s] (URLEncoder/encode (str s) StandardCharsets/UTF_8))

(defn- view-href
  "The link to the view of selector, grouped by the label group-by when given."
  [selector & [group-by]]
  (str "/view?selector=" (enc selector) (when group-by (str "&group-by=" (enc group-by)))))

(defn- when-str
  "The timestamp at to the minute, with a space for the T, or nil."
  [at] (some-> at (subs 0 (min 16 (count at))) (str/replace "T" " ")))

(defn- chips
  "The labels as chips, each linking to the view of its label."
  [labels]
  [:div.chips
   (for [[key value] (sort labels)]
     [:a.chip {:href (view-href (str "label:" key "=" value))} [:b key "="] value])])

(defn- signature-badge
  "The badge of a record whose signature does not verify; nil for a
   verified one or when the state is not known."
  [state]
  (case state
    :unsigned [:span.badge.unsigned {:title "no signature"} "unsigned"]
    :bad-signature [:span.badge.bad-signature
                    {:title "the signature does not verify as its actor against the actors file"}
                    "bad signature"]
    nil))

(defn- standing
  "An entry's standing as badges: held and failed observations, disputed, stale, forked, and its signature."
  [{:keys [held failed last-held disputed? stale? forked?]} signature]
  [:div.standing
   [:span.badge.held {:title (str "independent held observations" (when last-held (str ", last " (when-str last-held))))}
    "held " held]
   (when (pos? failed) [:span.badge.failed "failed " failed])
   (when disputed? [:span.badge.disputed "disputed"])
   (when stale? [:span.badge.stale "stale"])
   (when forked? [:span.badge.disputed {:title "several revisions build on the same history without seeing each other"} "forked"])
   (signature-badge signature)])

(defn- layout
  "A whole HTML page titled title, its search box holding selector, around content."
  [{:keys [title selector]} & content]
  (str "<!doctype html>"
       (h/html
        [:html {:lang "en"}
         [:head
          [:meta {:charset "utf-8"}]
          [:meta {:name "viewport" :content "width=device-width, initial-scale=1"}]
          [:title (if title (str title " · kajero") "kajero")]
          [:style (h/raw css)]
          [:script (h/raw theme-script)]]
         [:body
          [:header.top
           [:div.bar
            [:a.brand {:href "/"} logo "kajero"]
            [:form.search {:action "/view" :method "get" :role "search"}
             [:input {:name "selector" :value (or selector "") :aria-label "Selector"
                      :placeholder "label:system=calico not disputed ~apiservices"}]]
            [:nav [:a {:href "/"} "Pages"] [:a {:href "/labels"} "Labels"] [:a {:href "/new"} "New entry"]]
            (when-let [{:keys [actor csrf]} *viewer*]
              [:form.logout {:method "post" :action "/auth/logout"}
               [:span.meta actor] " "
               [:input {:type "hidden" :name "token" :value csrf}]
               [:button.theme {:type "submit" :style "line-height:1.2"} "Log out"]])
            [:button.theme {:type "button" :onclick "kajeroTheme()" :aria-label "Switch between light and dark"} theme-icon]]]
          [:main content]]])))

(defn- cell-text
  "The text of the table cell of v."
  [v]
  (cond (keyword? v) (name v) (string? v) v (nil? v) "" :else (pr-str v)))

(defn- pretty
  "x as EDN for a person to read (see kajero.print/pretty)."
  [x] (kp/pretty x))

(defn- schema-form
  "The malli form of the schema the entry names, or nil."
  [nb {:keys [schema]}]
  (when schema (:data (k/current nb (:entry schema)))))

(defn- data-view
  "The revision's data for a human: a sortable table for a list of maps, a
   definition list for a map, a schema as EDN, anything else pretty-printed."
  [nb {:keys [data labels schema used-by outdated-schema?] :as e}]
  (when (contains? e :data)
    [:div.data
     (cond
       (= "schema" (get labels "kind"))
       (list [:p.schema-note "malli schema"] [:pre [:code (pretty data)]]
             (when (seq used-by)
               [:p.schema-note (str "used by " (count used-by) " "
                                    (if (= 1 (count used-by)) "entry" "entries") ": ")
                (interpose ", " (for [{:keys [entry title current?]} used-by]
                                  [:span [:a {:href (str "/e/" entry)} title]
                                   (when-not current? " (older revision)")]))]))

       (= "migration" (get labels "kind"))
       (list [:p.schema-note "migration from "
              [:a {:href (str "/e/" (:from data))} (or (:title (k/current nb (:from data))) (:from data))]
              " to "
              [:a {:href (str "/e/" (:to data))} (or (:title (k/current nb (:to data))) (:to data))]]
             [:pre [:code (pretty (:steps data))]])

       (data/table? data)
       (let [cols (data/columns data (schema-form nb e))]
         [:table.grid-data
          [:thead [:tr (for [c cols] [:th (cell-text c)])]]
          [:tbody (for [row data]
                    [:tr (for [c cols :let [v (get row c)]]
                           [:td {:class (when (number? v) "num") :data-v (cell-text v)} (cell-text v)])])]])

       (map? data)
       [:dl.data (for [[k v] data] (list [:dt (cell-text k)] [:dd (cell-text v)]))]

       :else [:pre [:code (pretty data)]])
     (when schema
       [:p.schema-note "fits schema " [:a {:href (str "/e/" (:entry schema))}
                                       (or (:title (k/current nb (:entry schema))) (:entry schema))]
        (when outdated-schema? " in an older revision; the schema changed since")])]))

(defn- ticket-chips
  "The tik tickets an entry cites, with their current stages and problems."
  [tickets]
  (when (seq tickets)
    [:div {:style "margin:.4rem 0"}
     (for [{:keys [ticket title current problems verification]} tickets]
       [:a.ticket {:href (view-href (str "ticket=" ticket)) :title (str "entries citing tik ticket " ticket)}
        [:span "tik " (subs ticket 0 8)]
        (when title [:span title])
        (when (seq current) [:span.stage (str/join " " current)])
        (when (= :pending verification) [:span.pending "verifying, no stage shown yet"])
        (when (seq problems) [:span.problem (str "no stage shown: " (str/join ", " problems))])])]))

(defn- evidence-chips
  "What the evidence resolvers say about an entry's Git commits,
   digest-pinned URLs and GitHub pull requests and issues."
  [checks]
  (when (seq checks)
    [:div {:style "margin:.4rem 0"}
     (for [{:keys [kind verification reason repository commit url]} checks]
       [:span.ticket {:title reason}
        [:span (str kind " " (or (when commit (str repository "@" (subs commit 0 (min 12 (count commit))))) url))]
        (case verification
          :verified [:span.stage (str "verified: " reason)]
          :pending [:span.pending "checking"]
          [:span.problem (str (name verification) ": " reason)])])]))

(defn- sheet
  "An entry as a sheet of a view: its title, labels and standing, and with full? its body and data."
  [nb {:keys [entry title body labels at actor standing signature] for-actor :for :as e} full?]
  [:article.sheet
   [:h3 [:a {:href (str "/e/" entry)} title]]
   (chips labels)
   (kajero.web/standing standing signature)
   (if full?
     (list [:div.body (markdown body)] (data-view nb e))
     (when-let [s (:summary e)] [:p.meta s]))
   [:div.meta (when actor (str (by actor for-actor) " · ")) (when-str at)]])

(defn- grouped
  "entries rendered by render, under a heading per value of the label group-by when it is given."
  [entries group-by render]
  (if (str/blank? group-by)
    (map render entries)
    (for [[value es] (sort-by #(or (key %) "~") (clojure.core/group-by #(get-in % [:labels group-by]) entries))]
      [:section.group [:h2 group-by " = " (or value "(none)")] (map render es)])))

;; ------------------------------------------------------------------ pages

(defn- checkpoint-notice
  "The home page's account of the checkpoints: a line saying the
   checkpoint is still being compared while the notebook warms up, an
   alert naming the records of the latest checkpoint that are gone and
   every warning about a checkpoint, else one line with the latest
   checkpoint's root and age; nothing when checkpoints are off."
  [nb]
  (let [{:keys [enabled? warnings latest covered records missing missing-records warm-up]} (k/checkpoint-status nb)
        gone (if (number? missing) (long missing) 0)]
    (when (or enabled? (seq warnings))
      [:div
       (case (:state warm-up)
         :warming [:p.meta "Checkpoints: warming up. The records are not compared with the latest checkpoint yet, "
                   "so missing records are not known; signatures are judged as each page asks for them."]
         :failed [:section.alert [:h2 "Checkpoints"]
                  [:p (str "The checkpoint warm-up failed, so missing records are not known: " (:error warm-up))]]
         nil)
       (when (or (pos? gone) (seq warnings))
         [:section.alert
          [:h2 "Checkpoints"]
          (when (pos? gone)
            [:div
             [:p (str gone " records the latest checkpoint held are missing from the store. "
                      "A notebook only grows, so a record was deleted or edited in place. ")
              [:a {:href (view-href "missing-records")} "Entries with missing records"]]
             [:ul (for [{:keys [hash kind entries]} missing-records]
                    [:li [:code hash] " " (name kind) " "
                     (for [e entries] [:a {:href (str "/e/" (enc e))} e " "])])]])
          (when (seq warnings)
            [:ul (for [w warnings] [:li w])])])
       (when (and latest (number? missing))
         [:p.meta (str "Checkpoint " (subs (:root latest) 0 19) "… signed " (when-str (:at latest))
                       ", covering " covered " of " records " records.")])])))

(defn- home
  "The home page: the saved pages and the recently changed entries."
  [nb]
  (layout {}
          [:h1 "Notebook"]
          [:p.lead "Pages are saved selectors; every entry appears wherever a selector matches it."]
          (checkpoint-notice nb)
          [:h2 "Pages"]
          (if-let [ps (seq (k/pages nb))]
            [:div.grid (for [{:keys [name title selector intro]} ps]
                         [:a.card {:href (str "/p/" name) :style "text-decoration:none;color:inherit"}
                          [:strong title] [:div.selector selector]
                          (when-not (str/blank? intro) [:p.meta (first (str/split-lines intro))])])]
            [:p.empty "No pages yet. Search for a selector and save the view as a page."])
          [:h2 "Recently changed"]
          (let [recent (k/recent nb 12)]
            (if (seq recent) (map #(sheet nb % false) recent) [:p.empty "The notebook is empty."]))))

(defn- full-entries
  "The entries selector picks, whole, without counting a search."
  [nb selector]
  (k/entries nb (map :entry (k/search nb selector))))

(defn- view
  "The view of the selector in the query, counted as a search, grouped by its group-by label."
  [nb {:strs [selector group-by]} token]
  (let [entries (k/entries nb (map :entry (k/search! nb nil selector)))]
    (layout {:title (if (str/blank? selector) "Every entry" selector) :selector selector}
            [:h1 (if (str/blank? selector) "Every entry" "View")]
            [:p.selector (or (not-empty selector) "(every entry)") " · " (count entries) " entries"]
            (if (seq entries)
              (grouped entries group-by #(sheet nb % true))
              [:p.empty "Nothing matches."])
            [:details {:style "margin-top:2rem"}
             [:summary "Save this view as a page"]
             [:form.stack {:method "post" :action "/pages" :style "margin-top:.8rem;max-width:520px"}
              [:input {:type "hidden" :name "token" :value token}]
              [:input {:type "hidden" :name "selector" :value (or selector "")}]
              [:label.f "Name (lower-case, dashes)" [:input {:name "name" :required true :pattern "[a-z0-9][a-z0-9-]*"}]]
              [:label.f "Title" [:input {:name "title"}]]
              [:label.f "Group by label key" [:input {:name "group-by" :value (or group-by "") :placeholder "kind"}]]
              [:label.f "Intro (Markdown)" [:textarea {:name "intro" :style "min-height:5rem"}]]
              [:button.go {:type "submit"} "Save page"]]])))

(defn- saved-page
  "The saved page name, or nil when there is none."
  [nb name]
  (when-let [{:keys [title intro selector group-by]} (k/page nb name)]
    (let [entries (full-entries nb (str selector " not superseded"))]
      (layout {:title title :selector selector}
              [:h1 title]
              (when-not (str/blank? intro) [:div.body.lead (markdown intro)])
              [:p.selector [:a {:href (view-href selector group-by)} selector] " · " (count entries) " entries"]
              (if (seq entries) (grouped entries group-by #(sheet nb % true)) [:p.empty "Nothing matches yet."])))))

(defn- mark-restores
  "The history with each revision that lifted a retirement marked :restored?."
  [records]
  (first (reduce (fn [[acc retired?] r]
                   (if (= :revision (:kind r))
                     [(conj acc (cond-> r (and retired? (not (:retired r))) (assoc :restored? true)))
                      (some? (:retired r))]
                     [(conj acc r) retired?]))
                 [[] false]
                 records)))

(defn- history-item
  "One revision, observation or link of an entry's history as a list item."
  [{:keys [kind actor at outcome evidence title type source target hash signature retired restored?
           corrects corrected-by selector] for-actor :for}]
  [:li {:class (if (= kind :observation) (str "observation-" outcome) (name kind))}
   [:div [:strong (case kind
                    :revision (cond retired (str "retired: " (:reason retired))
                                    restored? "restored"
                                    :else (str "revised: " title))
                    :observation (str "observed: " outcome)
                    :link (str source " " type " " target))]]
   [:div.meta (by actor for-actor) " · " (when-str at) (case signature
                                                         :unsigned " · unsigned"
                                                         :bad-signature " · bad signature"
                                                         nil)]
   (when (seq evidence) [:div.meta "evidence: " (str/join "; " evidence)])
   (when selector [:div.meta "missed by: " selector])
   (when corrects [:div.meta "corrects " (subs corrects 0 (min 19 (count corrects)))])
   (when corrected-by [:div.meta.corrected "corrected by " (subs corrected-by 0 (min 19 (count corrected-by)))
                       " - no longer counts"])
   [:div.selector {:title hash} (subs hash 0 (min 19 (count hash)))]])

(defn- entry-page
  "The page of entry id, with its forms carrying token, or nil when there is no such entry."
  [nb id token]
  (when-let [{:keys [title body labels standing evidence links revision actor at signature tickets retired heads] for-actor :for checks :evidence-checks :as e} (k/open! nb nil id)]
    (layout {:title title}
            [:article.sheet
             [:h1 title]
             (chips labels)
             (kajero.web/standing standing signature)
             (when retired
               [:p.retired [:span.badge.retired "retired"] " " (:reason retired)
                " - left out of searches until it is restored"])
             (when (seq heads)
               [:div.meta
                [:p "This entry is forked: these revisions were written on the same history by copies of the notebook"
                 " that had not seen each other. The page shows the first of them; the history holds every one. A"
                 " revision that names all of them as its bases joins them again."]
                [:ul (for [h heads] [:li [:span.selector h]])]])
             [:div.body (markdown body)]
             (data-view nb e)
             (when (seq evidence) [:p.meta "evidence: " (str/join "; " evidence)])
             (ticket-chips tickets)
             (evidence-chips checks)
             [:p.meta (by actor for-actor) " · " (when-str at) " · " [:span.selector revision]]
             (when (seq links)
               [:p.meta "links: "
                (interpose ", " (for [{:keys [source type target]} links]
                                  [:span [:a {:href (str "/e/" source)} (if (= source id) "this" "another entry")]
                                   " " type " "
                                   [:a {:href (str "/e/" target)} (if (= target id) "this" "another entry")]]))])]
            [:div.row {:style "margin-top:1.4rem"}
             [:section.card
              [:h2 {:style "margin-top:0"} "Observe"]
              [:p.meta "Record a fresh check of this revision, with what you ran or read."]
              [:form.stack {:method "post" :action (str "/e/" id "/observe")}
               [:input {:type "hidden" :name "token" :value token}]
               [:input {:type "hidden" :name "revision" :value revision}]
               [:label.f "Evidence" [:input {:name "evidence" :placeholder "kubectl get apiservices | grep calico"}]]
               [:div {:style "display:flex;gap:.6rem"}
                [:button.go.held {:type "submit" :name "outcome" :value "held"} "It held"]
                [:button.go.failed {:type "submit" :name "outcome" :value "failed"} "It failed"]]]]
             [:section.card
              [:h2 {:style "margin-top:0"} "History"]
              [:ol.timeline (map history-item (reverse (mark-restores (k/history nb id))))]]]
            [:details.card {:style "margin-top:1rem"}
             [:summary "Revise this entry"]
             [:form.stack {:method "post" :action (str "/e/" id "/revise") :style "margin-top:.8rem"}
              [:input {:type "hidden" :name "token" :value token}]
              [:input {:type "hidden" :name "base" :value revision}]
              [:label.f "Title" [:input {:name "title" :value title}]]
              [:label.f "Labels (key=value, one per line)"
               [:textarea {:name "labels" :style "min-height:5rem"} (str/join "\n" (map #(str/join "=" %) (sort labels)))]]
              [:label.f "Body (Markdown)" [:textarea {:name "body"} body]]
              [:label.f "Evidence" [:input {:name "evidence"}]]
              [:button.go {:type "submit"} "Save revision"]]]
            (if retired
              [:form.card {:method "post" :action (str "/e/" id "/restore") :style "margin-top:1rem"}
               [:input {:type "hidden" :name "token" :value token}]
               [:input {:type "hidden" :name "base" :value revision}]
               [:button.go {:type "submit"} "Restore this entry"]]
              [:details.card {:style "margin-top:1rem"}
               [:summary "Retire this entry"]
               [:p.meta "For an entry written by mistake, as a test, or twice. It keeps its history and can be restored. When a better entry replaces it, link it as superseded instead."]
               [:form.stack {:method "post" :action (str "/e/" id "/retire") :style "margin-top:.8rem"}
                [:input {:type "hidden" :name "token" :value token}]
                [:input {:type "hidden" :name "base" :value revision}]
                [:label.f "Reason" [:input {:name "reason" :required true}]]
                [:button.go {:type "submit"} "Retire"]]]))))

(defn- labels-page
  "The page of every label in use with its count."
  [nb]
  (layout {:title "Labels"}
          [:h1 "Labels"]
          [:p.lead "Every label of a current revision. Reuse these before inventing new ones."]
          (for [[key values] (k/labels nb)]
            [:section.group
             [:h2 [:a {:href (view-href (str "label:" key) key)} key]]
             [:div.chips (for [[value n] (sort-by (comp - val) values)]
                           [:a.chip {:href (view-href (str "label:" key "=" value))} value " " [:b n]])]])))

(defn- new-page
  "The form of a new entry, carrying token."
  [token]
  (layout {:title "New entry"}
          [:h1 "New entry"]
          [:form.stack.card {:method "post" :action "/new" :style "max-width:760px"}
           [:input {:type "hidden" :name "token" :value token}]
           [:label.f "Title" [:input {:name "title" :required true}]]
           [:label.f "Labels (key=value, one per line)" [:textarea {:name "labels" :style "min-height:5rem" :placeholder "kind=gotcha\nsystem=calico"}]]
           [:label.f "Body (Markdown)" [:textarea {:name "body"}]]
           [:label.f "Evidence" [:input {:name "evidence"}]]
           [:button.go {:type "submit"} "Write entry"]]))

(defn- problem
  "The page refusing a request with status and message."
  [status message]
  {:status status
   :body (layout {:title "Refused"} [:h1 "Refused"] [:div.notice message] [:p [:a {:href "javascript:history.back()"} "Back"]])})

;; ----------------------------------------------------------------- server

(defn- decode
  "s URL-decoded."
  [s] (URLDecoder/decode (str s) StandardCharsets/UTF_8))

(defn- params
  "The URL-encoded pairs of s as a map of each decoded name to its last
   decoded value, read by briko.http.server/parse-query within `opts`
   (its bounds). A malformed escape, bytes that are not UTF-8 or more than
   the bounds is a refusal (an ex-info), which `respond` answers with 400."
  ([s] (params s nil))
  ([s opts]
   (update-vals (server/parse-query s opts) peek)))

(defn- form-params
  "The fields of a form body of at most `max-chars` characters, or
   ::malformed when parse-query refuses it, which no browser's form
   causes."
  [s max-chars]
  (try (params s {:max-chars max-chars})
       (catch clojure.lang.ExceptionInfo e
         (if (server/refusal? e) ::malformed (throw e)))))

(defn- label-lines
  "The labels of a form field holding key=value lines, or nil for none."
  [s]
  (not-empty (into {} (keep #(let [[k v] (map str/trim (str/split % #"=" 2))]
                               (when-not (str/blank? k) [k (or v "")])))
                   (str/split-lines (or s "")))))

(defn- evidence
  "The evidence of a form field: its text trimmed, or none when blank."
  [s] (if (str/blank? s) [] [(str/trim s)]))

(defn- redirect
  "A 303 to to."
  [to] {:status 303 :headers {"Location" to}})

(defn- post
  "The response to a form posted to path, written as writer once the form carries token."
  [nb writer token path form]
  (when-not (jwt/same-text? token (get form "token"))
    (throw (ex-info "the form is not from this server; reload the page" {:reason :kajero/bad-token})))
  (let [[_ id action] (re-matches #"/e/([^/]+)/(revise|observe|retire|restore)" path)]
    (cond
      (= path "/new")
      (let [{:keys [entry]} (k/write! nb (merge writer {:title (get form "title") :body (get form "body")
                                                        :labels (label-lines (get form "labels"))
                                                        :evidence (evidence (get form "evidence"))}))]
        (redirect (str "/e/" entry)))

      (= path "/pages")
      (let [{:keys [page]} (k/save-page! nb (merge writer {:name (get form "name") :title (get form "title")
                                                           :intro (get form "intro") :selector (get form "selector")
                                                           :group-by (get form "group-by")}))]
        (redirect (str "/p/" page)))

      (= action "revise")
      (do (k/revise! nb id (merge writer {:base (get form "base") :title (get form "title") :body (get form "body")
                                          :labels (label-lines (get form "labels"))
                                          :evidence (evidence (get form "evidence"))}))
          (redirect (str "/e/" (enc id))))

      (= action "retire")
      (do (k/retire! nb id (merge writer {:base (get form "base") :reason (get form "reason")}))
          (redirect (str "/e/" (enc id))))

      (= action "restore")
      (do (k/restore! nb id (merge writer {:base (get form "base")}))
          (redirect (str "/e/" (enc id))))

      (= action "observe")
      (do (k/observe! nb id (merge writer {:outcome (get form "outcome") :revision (get form "revision")
                                           :evidence (evidence (get form "evidence"))}))
          (redirect (str "/e/" (enc id))))

      :else nil)))

(defn- refusal-status
  "503 for a question the notebook can answer only once it has warmed up,
   else 400."
  [e]
  (if (= :kajero/warming-up (:reason (ex-data e))) 503 400))

(defn- edn-response
  "value as an EDN response with status."
  [status value]
  {:status status
   :headers {"Content-Type" "application/edn; charset=utf-8"}
   :body (kp/edn-str value)})

(defn- edn-read
  "The EDN a tool reads instead of a page: the same data the pages render,
   for probes and scripts. nil when the path names none."
  [nb path q]
  (let [[_ id] (re-matches #"/e/([^/]+)\.edn" path)
        [_ hid] (re-matches #"/e/([^/]+)/history\.edn" path)]
    (try
      (some->> (cond
                 (= path "/view.edn") (k/search nb (get q "selector" ""))
                 (= path "/labels.edn") (k/labels nb)
                 (= path "/citations.edn") (k/verify-citations nb (provenance/split-list (get q "cite")))
                 id (k/entry nb (decode id))
                 hid (let [h (k/history nb (decode hid))] (when (seq h) h)))
               (edn-response 200))
      (catch clojure.lang.ExceptionInfo e
        (edn-response (refusal-status e) {:refused (some-> (:reason (ex-data e)) name) :message (ex-message e)})))))

(defn respond
  "The response to one request: {:status :headers :body}, or nil for 404.
   A path ending in .edn answers with data instead of a page."
  [nb writer token {:keys [method path query form cross-site?]}]
  (try
    (if (= method "POST")
      (if cross-site?
        (problem 403 "a cross-site request can not write into the notebook")
        (post nb writer token path form))
      (let [q (params query)
            [_ id] (re-matches #"/e/([^/.]+)" path)
            [_ page-name] (re-matches #"/p/([a-z0-9-]+)" path)]
        (if (str/ends-with? path ".edn")
          (edn-read nb path q)
          (some->> (cond
                     (= path "/") (home nb)
                     (= path "/view") (view nb q token)
                     (= path "/labels") (labels-page nb)
                     (= path "/new") (new-page token)
                     id (entry-page nb (decode id) token)
                     page-name (saved-page nb page-name))
                   (hash-map :status 200 :body)))))
    (catch clojure.lang.ExceptionInfo e
      (problem (refusal-status e) (str (ex-message e)
                                       (when-let [c (:current (ex-data e))]
                                         (str " - someone revised it meanwhile; the current revision is " c)))))))

(def ^:private max-body
  "The largest request body read, in bytes; a larger one is refused before
   it is parsed. A body on /mcp is one JSON-RPC message, so the bound is
   the longest message kajero.mcp reads."
  mcp/max-message-bytes)

(defn guard-config
  "The briko.loopback configuration of this server on 127.0.0.1:`port`,
   bounding a request body by `max-bytes`."
  ([port] (guard-config port max-body))
  ([port max-bytes]
   (loopback/config {:host "127.0.0.1" :port port :max-body-bytes max-bytes})))

(defn request-guard
  "A refusal for a request this server must not answer, decided before its
   body is read, else nil. `cfg` comes from `guard-config`.

   The server listens on 127.0.0.1, but a web page can still reach it by
   making its own host name resolve to 127.0.0.1 (DNS rebinding); the
   browser then treats the server as that page's origin and sends the page's
   host name. So every request must name this server as its Host (421), a
   request carrying a foreign Origin is refused (403), and so is one whose
   Content-Length exceeds the bound (413). A POST to the pages must also
   carry this server's own Origin, which browsers send with every form. A
   process of the same local user is not stopped by this: it can read the
   signing key itself."
  [cfg {:keys [method path] :as request}]
  (or (loopback/guard cfg request)
      (when (and (= "POST" method) (not= "/mcp" path))
        (loopback/origin-refusal cfg request {:required? true}))))

(def ^:private malformed-form
  "The refusal of a form body that is not URL-encoded, which no browser sends."
  {:status 400 :headers {"Content-Type" "text/plain; charset=utf-8"} :body "the form body is not URL-encoded"})

(defn with-body
  "`request` with its body read from the stream `in`, at most `max-bytes`
   of it: the bytes as :raw, which /mcp reads so that a body that is not
   UTF-8 is refused rather than read with replacement characters, the text
   as :body, and the fields of a page's form as :form. nil when the body is
   longer than `max-bytes`."
  [request in max-bytes]
  (when-let [raw (loopback/read-body in max-bytes)]
    (let [body (String. ^bytes raw StandardCharsets/UTF_8)]
      (assoc request
             :raw raw
             :body body
             ;; Only the pages take form posts; /mcp carries JSON, in which
             ;; a percent sign is just a character.
             :form (when (not= "/mcp" (:path request)) (form-params body max-bytes))))))

(defn handle
  "The response to `request`, whose body is the stream `in`, or nil for
   404. `request-guard` under `cfg` decides first, without reading the
   body; a POST's body is then read within `max-bytes` (413 beyond it),
   and a form that is not URL-encoded is refused (400). Everything else
   goes to `route`, a function of the request with its body."
  [cfg max-bytes route {:keys [method] :as request} in]
  (or (request-guard cfg request)
      (if (= "POST" method)
        (if-let [request (with-body request in max-bytes)]
          (if (= ::malformed (:form request)) malformed-form (route request))
          (:too-large loopback/refusals))
        (route request))))

(defn- exchange->request
  "The request of `ex` as the handlers read it, without its body."
  [^HttpExchange ex]
  (let [uri (.getRequestURI ex)
        headers (.getRequestHeaders ex)]
    {:method (.getRequestMethod ex)
     :path (.getRawPath uri)
     :query (.getRawQuery uri)
     ;; every header by its lower-cased name, one value as a string and
     ;; several as a vector, as briko.loopback and briko.mcp.http take
     ;; them, so a header sent twice is refused
     :headers (into {} (for [[h vs] headers]
                         [(str/lower-case h) (if (= 1 (count vs)) (first vs) (vec vs))]))
     :cross-site? (= "cross-site" (.getFirst headers "Sec-Fetch-Site"))}))

(def ^:private page-headers
  "The headers every response carries unless it names them itself:
   X-Content-Type-Options nosniff, Referrer-Policy no-referrer and a CSP
   that lets the pages run their own inline styles and scripts, show
   images, and post forms only to this server, and that no page may
   frame."
  (server/security-headers
   {:csp "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' https: data:; form-action 'self'; frame-ancestors 'none'"}))

(defn- send!
  "Sends the response map to `ex`."
  [^HttpExchange ex {:keys [status headers body]}]
  (let [bytes (.getBytes (str body) StandardCharsets/UTF_8)
        hs (.getResponseHeaders ex)]
    (.set hs "Content-Type" (get headers "Content-Type" "text/html; charset=utf-8"))
    (doseq [[k v] page-headers] (.set hs k v))
    ;; a vector of values is sent as that many headers, as Set-Cookie needs
    (doseq [[k v] headers]
      (if (sequential? v)
        (do (.remove hs k) (doseq [x v] (.add hs k (str x))))
        (.set hs k v)))
    (.sendResponseHeaders ex status (if (empty? bytes) -1 (alength bytes)))
    (with-open [out (.getResponseBody ex)] (.write out bytes))))

(defn surfaces
  "What a server offers: the names in `given` (comma-separated http and
   mcp), else http, plus mcp when MCP has a token file or a token store."
  [given token?]
  (let [s (if (str/blank? given)
            (cond-> #{"http"} token? (conj "mcp"))
            (set (map str/trim (str/split given #","))))]
    (when-let [unknown (seq (remove #{"http" "mcp"} s))]
      (throw (ex-info (str "KAJERO_SURFACES knows http and mcp, not " (str/join "," unknown)) {})))
    (when (and (s "mcp") (not token?))
      (throw (ex-info "KAJERO_SURFACES=mcp needs KAJERO_MCP_TOKENS or KAJERO_MCP_TOKEN_FILE" {})))
    s))

(defn request-event
  "The log event of one request: method, path without its query, its
   route, status, milliseconds and, for an authenticated MCP request, the
   actor its token maps to. The query is left out so search words stay
   out of the log, and no header is logged, so a token never is."
  [method path status ms actor]
  {:event "http-request" :level "info"
   :msg (str/join " " (cond-> [method path status (str ms "ms")] actor (conj (str "actor=" actor))))
   :method method :path path :route (ops/route path) :status status :ms ms :actor actor})

(defn- log-request!
  [^HttpExchange ex status started actor]
  (log/emit! (request-event (.getRequestMethod ex) (.getRawPath (.getRequestURI ex)) status
                            (quot (- (System/nanoTime) (long started)) 1000000) actor)))

(defn- log-error!
  "An internal error with its stack trace; the client sees only the message,
   so this is the server's record of it."
  [^HttpExchange ex ^Throwable t]
  (let [trace (java.io.StringWriter.)
        method (.getRequestMethod ex)
        path (.getRawPath (.getRequestURI ex))]
    (.printStackTrace t (java.io.PrintWriter. trace))
    (log/emit! {:event "internal-error" :level "error"
                :msg (str/join " " ["internal error on" method path "\n" (str trace)])
                :method method :path path :route (ops/route path) :trace (str trace)})))

(defn mcp-config
  "What /mcp serves with for the notebook `nb`, from the environment `env`
   (a function of a variable's name):
   - KAJERO_MCP_TOKENS, the token store of per-agent tokens (see
     kajero.tokens), read once here so a missing or insecure store fails
     the start, and again whenever it changes;
   - KAJERO_MCP_TOKEN_FILE, the single bearer token of a server that has
     not moved to per-agent tokens, read by briko.loopback/read-token-file,
     which refuses a file its group or others can reach and a token
     shorter than 32 characters; it writes as KAJERO_MCP_ACTOR, signed
     with KAJERO_MCP_KEY.
   Either or both may be set; a token of the store writes as its own
   actor. The skill manifest is signed as KAJERO_MCP_ACTOR when it is
   set, else as the pages' KAJERO_ACTOR."
  [nb env]
  (let [store-path (env "KAJERO_MCP_TOKENS")
        token-file (env "KAJERO_MCP_TOKEN_FILE")
        legacy (when token-file
                 {:token (loopback/read-token-file token-file)
                  :writer {:actor (env "KAJERO_MCP_ACTOR") :key (env "KAJERO_MCP_KEY")}})
        store (when store-path
                (tokens/read-store store-path)
                (tokens/source store-path))]
    (when-not (or store legacy)
      (throw (ex-info "MCP needs KAJERO_MCP_TOKENS or KAJERO_MCP_TOKEN_FILE" {})))
    {:authenticate (tokens/authenticator {:store store :legacy legacy :verifier (:verifier nb)})
     ;; ready while the token store reads, as a request would read it
     :checks (cond-> [["skills" #(do @skills/served true)]]
               store (conj ["tokens" #(do (tokens/records store) true)]))
     :writer (:writer legacy)
     :sign-as (if (env "KAJERO_MCP_ACTOR")
                {:actor (env "KAJERO_MCP_ACTOR") :key (env "KAJERO_MCP_KEY")}
                {:actor (env "KAJERO_ACTOR") :key (env "KAJERO_KEY")})
     :store? (some? store)
     :legacy? (some? legacy)}))

(defn- too-many-page-requests
  "The 429 answer of a page request over the pages' budget."
  [denied]
  {:status 429
   :headers {"Content-Type" "text/plain; charset=utf-8"
             "Retry-After" (str (limits/retry-after-seconds denied))}
   :body "too many requests to the pages; retry after the seconds Retry-After names\n"})

(defn- notice
  "The page of a response of kajero.auth that names a notice: its title,
   message and, after a logout, a link to log in again."
  [{:keys [status headers] :kajero/keys [page login-link]}]
  {:status status
   :headers headers
   :body (layout {:title (:title page)}
                 [:h1 (:title page)]
                 [:div (if (< (long status) 400) {:class "lead"} {:class "notice"}) (:message page)]
                 (if login-link
                   [:p [:a {:href "/auth/login"} "Log in"]]
                   [:p [:a {:href "/"} "Back to the notebook"]]))})

(defn- with-notice
  [response]
  (if (:kajero/page response) (notice response) response))

(defn serve-pages
  "The response of the pages to `request`, written as `writer`, within
   the :pages budget of `limiter`.

   Without `auth` this is the pages as they are on loopback: forms carry
   `token`, writes go out as `writer`, and every page request shares one
   bucket. With `auth` (kajero.auth) the routes under /auth/ log people in
   and out, any other page or EDN read without a session is sent to the
   login (kajero.auth/unauthenticated), forms carry the session's CSRF
   token, writes go out as `writer` with :for naming the session's actor,
   and every person has a bucket of their own; requests without a session
   are bucketed by client address."
  [nb writer token limiter reg auth {:keys [client] :as request}]
  (let [s (when auth (auth/session auth request))
        bucket (cond (nil? auth) "" s (:actor s) :else (str "anon:" client))]
    (if-let [denied (limits/take! limiter :pages bucket)]
      (do (metrics/inc! reg "kajero_rate_limited_total" {:limit :pages :actor (or (:actor s) "")})
          (too-many-page-requests denied))
      (cond
        (nil? auth) (respond nb writer token request)
        (str/starts-with? (str (:path request)) "/auth/") (with-notice (or (auth/handle auth reg request)
                                                                           (problem 404 "no such page")))
        (nil? s) (with-notice (auth/unauthenticated request))
        :else (binding [*viewer* (select-keys s [:actor :csrf])]
                (some-> (respond nb (assoc writer :for (:actor s)) (:csrf s) request)
                        (assoc :kajero/actor (:actor s))))))))

(defn operations
  "What `start!` serves operators with, from the environment `env`: the
   rate limits of kajero.limits, an empty metrics registry over the gauges
   of `nb`, and the token of /metrics (see kajero.ops). A malformed limit
   or an insecure token file fails the start."
  [nb env]
  {:limiter (limits/limiter (limits/budgets env))
   :metrics (metrics/registry (ops/gauges nb (System/currentTimeMillis)))
   :metrics-token (ops/metrics-token env)})

(defn site-guard
  "The Host and Origin guard of the server: its loopback address and
   `port` without `auth`; with `auth` its public URL, and also the
   loopback names while it listens on loopback, so agents on the same
   machine keep reaching /mcp at 127.0.0.1."
  [port auth loopback?]
  (if-not auth
    (guard-config port)
    (let [public (auth/guard-config auth max-body)]
      (if loopback?
        (let [local (guard-config port)]
          (assoc public
                 :hosts (into (:hosts public) (:hosts local))
                 :origins (into (:origins public) (:origins local))))
        public))))

(def ^:private proxy-only
  {:status 403 :headers {"Content-Type" "text/plain; charset=utf-8"}
   :body "this server answers only its trusted reverse proxies\n"})

(defn- listener
  "An unstarted server on `bind`:`port`, speaking TLS with `tls`
   ({:cert :key}) when given. One virtual thread serves each request, so
   a slow request - a full search, a page citing many tik tickets - never
   holds up the others. The notebook is safe to share: see kajero.index
   and kajero.store."
  ^HttpServer [bind port tls]
  (let [address (InetSocketAddress. (InetAddress/getByName bind) (int port))
        ^HttpServer server (if-let [{:keys [cert key]} tls]
                             (doto (HttpsServer/create address 0)
                               (.setHttpsConfigurator (tls/configurator (tls/ssl-context cert key))))
                             (HttpServer/create address 0))]
    (.setExecutor server (Executors/newVirtualThreadPerTaskExecutor))
    server))

(def ^:private ops-not-found
  {:status 404 :headers {"Content-Type" "text/plain; charset=utf-8"}
   :body "the operator listener serves /healthz, /readyz and /metrics\n"})

(defn ops-route
  "The response of the operator listener to `request`: /healthz, /readyz
   under `checks`, /metrics from the registry `reg` to a request bearing
   `metrics-token`, and 404 for every other path."
  [checks reg metrics-token {:keys [path] :as request}]
  (case path
    "/healthz" (ops/healthz request)
    "/readyz" (ops/readyz checks request)
    "/metrics" (ops/metrics-response reg metrics-token request)
    ops-not-found))

(defn start-ops!
  "Starts the operator listener `ops-listener` ({:bind :port}, see
   kajero.network/ops-listener) and returns it, for `.stop`. It serves
   `ops-route` over `checks` and the :metrics and :metrics-token of
   `ops`, with the TLS of `tls` when given.

   It checks neither Host nor Origin and needs no login: it reads no
   entry, its health answers name checks only, and /metrics keeps its
   bearer token, which a page of another site cannot send. A request
   body is never read. Requests are counted in the metrics but not
   logged, so the probes of an orchestrator do not fill the log; an
   internal error is logged."
  ^HttpServer [{:keys [bind port]} checks {reg :metrics metrics-token :metrics-token} tls]
  (let [server (listener bind port tls)]
    (.createContext server "/"
                    (reify HttpHandler
                      (handle [_ ex]
                        (let [started (System/nanoTime)
                              status (try
                                       (let [response (ops-route checks reg metrics-token (exchange->request ex))]
                                         (send! ex response)
                                         (:status response 200))
                                       ;; The HTTP boundary, as in start!.
                                       #_{:splint/disable [lint/catch-throwable]}
                                       (catch Throwable t
                                         (log-error! ex t)
                                         (send! ex {:status 500 :body "internal error"})
                                         500)
                                       (finally (.close ex)))
                              route-name (ops/route (.getRawPath (.getRequestURI ex)))]
                          (metrics/inc! reg "kajero_http_requests_total" {:route route-name :status status})
                          (metrics/observe! reg "kajero_http_request_duration_seconds" {:route route-name}
                                            (/ (double (- (System/nanoTime) started)) 1e9))))))
    (.start server)
    server))

(defn start!
  "Starts the server on 127.0.0.1:`port`; returns it, for `.stop`. With
   `mcp`, it also serves MCP on /mcp (kajero.mcp/http-endpoint);
   with `pages?` false, it serves nothing but that and the operator
   endpoints. `mcp` is what kajero.mcp/http-endpoint takes, as
   `mcp-config` returns it.

   `ops` holds what `operations` returns: :limiter, the rate limits of
   /mcp and the pages; :metrics, the registry every request is counted
   in; :metrics-token, which serves /metrics to a request bearing it.
   Without `ops` the limits are kajero.limits/defaults, the registry is
   new, and /metrics is not served. /healthz and /readyz are always
   served and never limited.

   `site` holds :network, the settings of kajero.network (the address to
   listen on, TLS, trusted proxies; 127.0.0.1 without them), and :auth,
   the OIDC login of kajero.auth, without which the pages need none."
  ^HttpServer [nb writer port & [mcp pages? ops site]]
  (let [{auth :auth net :network} site
        net (or net {:bind "127.0.0.1" :loopback? true :proxies []})
        token (.formatHex (HexFormat/of) (let [b (byte-array 24)] (.nextBytes (SecureRandom.) b) b))
        {:keys [limiter metrics-token] reg :metrics} (merge {:limiter (limits/limiter limits/defaults)
                                                             :metrics (metrics/registry (ops/gauges nb (System/currentTimeMillis)))}
                                                            ops)
        cfg (site-guard port auth (:loopback? net))
        mcp-endpoint (when mcp (mcp/http-endpoint nb (assoc mcp :port port :limiter limiter :metrics reg
                                                            :origin (when auth cfg))))
        checks (into (ops/notebook-checks nb) (:checks mcp))
        route (fn [{:keys [path] :as request}]
                (cond
                  (= "/healthz" path) (ops/healthz request)
                  (= "/readyz" path) (ops/readyz checks request)
                  (= "/metrics" path) (ops/metrics-response reg metrics-token request)
                  (= "/mcp" path) (when mcp-endpoint
                                    (mcp-endpoint (assoc request :body (:raw request))))
                  (false? pages?) nil
                  :else (serve-pages nb writer token limiter reg auth request)))
        server (listener (:bind net) port (:tls net))]
    (.createContext server "/"
                    (reify HttpHandler
                      (handle [_ ex]
                        (let [started (System/nanoTime)
                              actor (volatile! nil)
                              peer (.getAddress (.getRemoteAddress ex))
                              status (try
                                       (let [response (if-not (network/answers? net peer)
                                                        proxy-only
                                                        (or (handle cfg max-body route
                                                                    (network/effective-request net peer (exchange->request ex))
                                                                    (.getRequestBody ex))
                                                            {:status 404 :body (layout {:title "Not found"} [:h1 "Not found"]
                                                                                       [:p.empty "No such page or entry."])}))]
                                         (vreset! actor (:kajero/actor response))
                                         (send! ex response)
                                         (:status response 200))
                                       ;; The HTTP boundary: any failure, an Error included,
                                       ;; answers 500 instead of leaving the exchange open.
                                       #_{:splint/disable [lint/catch-throwable]}
                                       (catch Throwable t
                                         (log-error! ex t)
                                         (send! ex {:status 500 :body (str "internal error: " (ex-message t))})
                                         500)
                                       (finally (.close ex)))]
                          (let [route-name (ops/route (.getRawPath (.getRequestURI ex)))]
                            (metrics/inc! reg "kajero_http_requests_total" {:route route-name :status status})
                            (metrics/observe! reg "kajero_http_request_duration_seconds" {:route route-name}
                                              (/ (double (- (System/nanoTime) started)) 1e9)))
                          (log-request! ex status started @actor)))))
    (.start server)
    server))

(defn site
  "The network settings and the OIDC login of the environment `env`, as
   `start!` takes them, refused when they must not serve together: an
   address beyond loopback without a login, TLS or a trusted proxy (see
   kajero.network/check!), or a login whose page writes the server could
   not sign, because KAJERO_ACTOR or KAJERO_KEY is missing."
  [env]
  (let [net (network/settings env)
        auth (auth/config env)]
    (network/check! net (some? auth))
    (when (and auth (not (and (env "KAJERO_ACTOR") (env "KAJERO_KEY"))))
      (throw (ex-info "an OIDC login needs KAJERO_ACTOR and KAJERO_KEY, the actor and key that attest page writes"
                      {:reason :kajero.oidc/bad-config})))
    {:network net :auth auth}))

(defn -main
  "kajero serve: the pages, and MCP on /mcp with KAJERO_MCP_TOKENS or
   KAJERO_MCP_TOKEN_FILE, on KAJERO_BIND (127.0.0.1 by default):KAJERO_PORT;
   with KAJERO_OIDC_ISSUER people log in to the pages."
  [& _]
  (let [env #(not-empty (System/getenv %))
        _ (log/configure! (log/format-of (env "KAJERO_LOG_FORMAT")))
        port (Long/parseLong (or (env "KAJERO_PORT") "7270"))
        {:keys [network] :as served} (site env)
        store {:dir (env "KAJERO_DIR") :path (or (env "KAJERO_DB") "notes.db")}
        nb (k/notebook (assoc store
                              :signing (keyword (or (env "KAJERO_SIGNING") "optional"))
                              :actors (env "KAJERO_ACTORS")
                              :tik-root (env "KAJERO_TIK_ROOT")
                              :evidence-config (env "KAJERO_EVIDENCE")
                              :checkpoint (checkpoint/settings env store)
                              ;; the checkpoint is read and the tree built
                              ;; by verify-in-background!, while we answer
                              :warm-up :background))
        offered (surfaces (env "KAJERO_SURFACES") (some? (or (env "KAJERO_MCP_TOKENS") (env "KAJERO_MCP_TOKEN_FILE"))))
        mcp (when (offered "mcp") (mcp-config nb env))
        ops (operations nb env)
        ops-listener (:ops network)]
    ;; A staged skill MCP cannot serve is a broken build: fail the start
    ;; instead of the first request.
    (when mcp @skills/served)
    (k/keep-flushing! nb)
    (k/keep-checkpointing! nb)
    (start! nb {:actor (env "KAJERO_ACTOR") :key (env "KAJERO_KEY")} port mcp (contains? offered "http") ops served)
    (when ops-listener
      (start-ops! ops-listener (into (ops/notebook-checks nb) (:checks mcp)) ops (:tls network)))
    ;; The index answers the current revisions from memory, so the
    ;; checkpoint warm-up and the verdicts run on a second thread.
    (k/verify-in-background! nb)
    (println (str "kajero on " (if (:tls network) "https" "http") "://"
                  (if (str/includes? (:bind network) ":") (str "[" (:bind network) "]") (:bind network)) ":" port ":"
                  (when (offered "http") " pages")
                  (when (= 2 (count offered)) " and")
                  (when mcp (str " MCP on /mcp ("
                                 (str/join " and " (cond-> []
                                                     (:store? mcp) (conj "per-agent tokens")
                                                     (:legacy? mcp) (conj "the token of KAJERO_MCP_TOKEN_FILE")))
                                 ")"))
                  "; rate limits "
                  (str/join ", " (for [[k b] (sort-by key (:budgets (:limiter ops)))]
                                   (str (name k) " " (limits/describe b))))
                  (when (:metrics-token ops) "; /metrics with KAJERO_METRICS_TOKEN_FILE")
                  (when-let [{:keys [bind port]} ops-listener]
                    (str "; /healthz, /readyz and /metrics also on "
                         (if (str/includes? bind ":") (str "[" bind "]") bind) ":" port))
                  (when-let [public (get-in served [:auth :settings :public-url])]
                    (str "; people log in with OIDC at " public))
                  (when (seq (:proxies network)) "; X-Forwarded-For and X-Forwarded-Host from KAJERO_TRUSTED_PROXIES")))))
