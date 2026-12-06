;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.secrets
  "Credentials in what a write carries.

   A notebook is a grow-only set of signed records that sync copies to
   every replica, so a token pasted into an entry cannot be taken back by a
   later revision. Every write therefore passes its text through these
   rules before it is signed, the way its data passes its schema, and a
   write carrying something credential-shaped is refused.

   The rules are data, modelled on the gitleaks rule set that betterleaks
   shares: each names its id, what it detects, the lower-case keywords one
   of which must occur before its pattern runs, and the pattern. A rule may
   carry :allow, a pattern for the published example values that are not
   credentials (AWS's documentation keys end in EXAMPLE), and :entropy, the
   least Shannon entropy in bits per character its secret group must have.
   A pattern stays linear in the length of the text: a quantifier that
   could backtrack across a long run is bounded or possessive, because a
   write may carry 16 MiB.

   A finding names the field, the rule and where in the field it sits - a
   line of a text, the position in the evidence list, the path into the
   data - and never the matched text, so a refusal can be logged, shown and
   returned without repeating the secret it refuses."
  (:require [clojure.math :as math]
            [clojure.string :as str]))

(def rules
  "Every rule a write is checked against, in the order findings report."
  [{:id "private-key"
    :description "a private key block (PEM or OpenSSH) with key material"
    :keywords ["private key"]
    ;; the header alone names a format; 64 base64 characters after it
    ;; (across lines, or across escaped \n of pasted JSON) are key material
    :pattern #"(?i)-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----(?:(?:\s|\\n)*+[A-Za-z-]++:[^\n]*+)*+(?:(?:\s|\\n)*+[A-Za-z0-9+/=]){64}"}
   {:id "age-secret-key"
    :description "an age secret key"
    :keywords ["age-secret-key-1"]
    :pattern #"AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}"}
   {:id "aws-access-key-id"
    :description "an AWS access key id"
    :keywords ["a3t" "akia" "asia" "abia" "acca"]
    :pattern #"\b((?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})\b"
    :allow #"EXAMPLE$"}
   {:id "github-token"
    :description "a GitHub personal access, OAuth, app or refresh token"
    :keywords ["ghp_" "gho_" "ghu_" "ghs_" "ghr_"]
    :pattern #"\bgh[pousr]_[0-9a-zA-Z]{36}\b"}
   {:id "github-fine-grained-pat"
    :description "a GitHub fine-grained personal access token"
    :keywords ["github_pat_"]
    :pattern #"\bgithub_pat_\w{82}\b"}
   {:id "gitlab-token"
    :description "a GitLab personal, project, deploy, runner, CI job, feed, mail, agent, OAuth or SCIM token"
    :keywords ["glpat-" "glptt-" "gldt-" "glrt-" "glcbt-" "glft-" "glimt-" "glagent-" "gloas-" "glsoat-"
               "glffct-"]
    :pattern #"\b(?:glpat|glptt|gldt|glrt|glcbt|glft|glimt|glagent|gloas|glsoat|glffct)-[0-9a-zA-Z_-]{20,}"}
   {:id "cloudflare-origin-ca-key"
    :description "a Cloudflare origin CA key"
    :keywords ["v1.0-"]
    :pattern #"\bv1\.0-[a-f0-9]{24}-[a-f0-9]{146}\b"}
   {:id "cloudflare-api-key"
    :description "a Cloudflare API token or global API key assigned to a cloudflare or CF_ name"
    :keywords ["cloudflare" "cf_" "cf-"]
    :pattern #"(?i)(?:cloudflare|\bcf[_-])[\w.-]{0,50}?[\"']?\s*(?:=|:|:=|=>)\s*[\"']?([a-z0-9_-]{37,40})(?![a-z0-9_-])"
    :entropy 3.5}
   {:id "slack-token"
    :description "a Slack bot, user, app or configuration token"
    :keywords ["xoxb-" "xoxp-" "xoxa-" "xoxo-" "xoxs-" "xoxr-" "xoxe-" "xapp-"]
    :pattern #"\bxox[bpaosre](?:\.xox[bpaosre])?-[0-9A-Za-z-]{10,}|\bxapp-\d-[A-Z0-9]+-\d+-[a-z0-9]+"}
   {:id "slack-webhook"
    :description "a Slack incoming webhook or workflow URL"
    :keywords ["hooks.slack.com"]
    :pattern #"hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9+/]{43,56}"}
   {:id "jwt"
    :description "a JSON Web Token"
    :keywords ["ey"]
    :pattern #"\bey[a-zA-Z0-9]{17,}\.ey[a-zA-Z0-9/\\_-]{17,}\.(?:[a-zA-Z0-9/\\_-]{10,}={0,2})?"}
   {:id "anthropic-api-key"
    :description "an Anthropic API or admin key"
    :keywords ["sk-ant-"]
    :pattern #"\bsk-ant-(?:api03|admin01)-[a-zA-Z0-9_-]{93}AA\b"}
   {:id "openai-api-key"
    :description "an OpenAI API key"
    :keywords ["t3blbkfj"]
    :pattern #"\bsk-(?:proj-|svcacct-|admin-)?[a-zA-Z0-9_-]{20,74}T3BlbkFJ[a-zA-Z0-9_-]{20,74}"}
   {:id "npm-token"
    :description "an npm access token"
    :keywords ["npm_"]
    :pattern #"\bnpm_[a-zA-Z0-9]{36}\b"}
   {:id "pypi-token"
    :description "a PyPI upload token"
    :keywords ["pypi-ageichlwas5vcmc"]
    :pattern #"pypi-AgEIcHlwaS5vcmc[\w-]{50,}"}
   {:id "stripe-key"
    :description "a Stripe secret or restricted key"
    :keywords ["sk_live_" "sk_test_" "rk_live_" "rk_test_"]
    :pattern #"\b[rs]k_(?:live|test)_[0-9a-zA-Z]{10,99}\b"}
   {:id "google-api-key"
    :description "a Google API key"
    :keywords ["aiza"]
    :pattern #"\bAIza[\w-]{35}(?![\w-])"}
   {:id "vault-token"
    :description "a HashiCorp Vault service or batch token"
    :keywords ["hvs." "hvb."]
    :pattern #"\bhv[sb]\.[\w-]{90,}"}
   {:id "url-password"
    :description "a password in the user information of a URL"
    :keywords ["://"]
    ;; scheme://user:password@host, where password is not a variable,
    ;; a placeholder in brackets or a row of masking characters
    :pattern #"\b[a-zA-Z][a-zA-Z0-9+.-]{1,20}://[^\s/:@\"'<>]{1,64}:([^\s/:@\"'<>$%{}*]{6,128})@[\w.-]+"
    :entropy 3.0}])

(defn- entropy
  "Shannon entropy of `s` in bits per character."
  ^double [^String s]
  (let [n (double (count s))]
    (if (zero? n)
      0.0
      (- (reduce (fn [acc c] (let [p (/ (double c) n)] (+ acc (* p (/ (math/log p) (math/log 2))))))
                 0.0
                 (vals (frequencies s)))))))

(defn- first-hit
  "The offset in `text` at which `rule` first finds a secret, nil when it
   finds none; `lower` is the lower-case form of `text`. A match is judged
   by its first group when the pattern has one."
  [{:keys [keywords ^java.util.regex.Pattern pattern allow] min-entropy :entropy} ^String text ^String lower]
  (when (some #(str/includes? lower %) keywords)
    (let [m (.matcher pattern text)]
      (loop []
        (when (.find m)
          (let [s (if (pos? (.groupCount m)) (or (.group m 1) (.group m)) (.group m))]
            (if (and (not (and allow (re-find allow s)))
                     (or (nil? min-entropy) (<= (double min-entropy) (entropy s))))
              (.start m)
              (recur))))))))

(defn- hits
  "[rule offset] for every rule that finds a secret in `text`, in rule order."
  [text]
  (when (and (string? text) (seq text))
    (let [lower (str/lower-case text)]
      (keep (fn [rule] (some->> (first-hit rule text lower) (vector rule))) rules))))

(defn scan-text
  "The ids of the rules that find a secret in `text`, in rule order."
  [text]
  (mapv (comp :id first) (hits text)))

(defn- line-at
  "The 1-based line of `text` that holds `offset`."
  [^String text offset]
  (inc (count (filter #(= \newline %) (subs text 0 offset)))))

(defn- texts
  "[path text] for every string in `x`, keywords and symbols by their full
   names, map keys as well as values. A path holds map keys and list
   positions. A key that is flagged itself, or is not a keyword, string or
   number, stands in a path as :key, so no path repeats a secret."
  [x]
  (letfn [(walk [path x]
            (cond
              (string? x) [[path x]]
              (or (keyword? x) (symbol? x)) [[path (subs (str x) (if (keyword? x) 1 0))]]
              (map? x) (mapcat (fn [[k v]]
                                 (let [key-texts (walk [] k)
                                       plain? (and (or (keyword? k) (string? k) (number? k))
                                                   (not-any? (comp seq hits second) key-texts))]
                                   (concat (map (fn [[_ t]] [(conj path :key) t]) key-texts)
                                           (walk (conj path (if plain? k :key)) v))))
                               x)
              (coll? x) (apply concat (map-indexed (fn [i v] (walk (conj path i) v)) x))
              :else nil))]
    (walk [] x)))

(defn- text-findings
  [field text]
  (for [[rule offset] (hits text)]
    {:field field :rule (:id rule) :line (line-at text offset)}))

(defn findings
  "The secrets the fields of a write carry, as {:field :rule} maps with
   :line for a text, :index for an evidence item and :path for data, in
   field order. `fields` maps a field name to its value: a string, a
   list of strings (evidence), a map of labels or any EDN value (data)."
  [fields]
  (vec (for [[field v] fields
             finding (cond
                       (nil? v) nil
                       (string? v) (text-findings field v)
                       (= "evidence" field) (for [[i item] (map-indexed vector v)
                                                  f (text-findings field (str item))]
                                              (-> f (dissoc :line) (assoc :index i)))
                       :else (for [[path t] (texts v)
                                   rule-id (scan-text t)]
                               {:field field :rule rule-id :path path}))]
         finding)))

(def ^:private max-reported
  "How many findings a refusal names."
  20)

(defn- where
  [{:keys [field line index path]}]
  (cond-> field
    line (str " line " line)
    index (str " item " index)
    (seq path) (str " at " (pr-str path))))

(defn check!
  "Refuses with ex-info {:reason :kajero/secret} when the fields carry a
   secret. Its data names every finding (up to max-reported) by field,
   rule and position, and the first one's :field and :rule at the top
   level; neither the data nor the message holds the matched text."
  [fields]
  (when-let [fs (seq (findings fields))]
    (let [shown (take max-reported fs)
          {:keys [field rule]} (first fs)]
      (throw (ex-info (str "the write carries what looks like a secret: "
                           (str/join ", " (map #(str (where %) " (" (:rule %) ")") shown))
                           (when (< max-reported (count fs)) (str " and " (- (count fs) max-reported) " more"))
                           "; remove it, or replace it with a placeholder, and write again")
                      {:reason :kajero/secret :field field :rule rule :findings (vec shown)})))))
