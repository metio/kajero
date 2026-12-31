;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.core-test
  (:require [briko.ssh-sign]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [kajero.core :as k]
            [kajero.record :as record]
            [kajero.standing :as standing]
            [kajero.store :as store]
            [kajero.test-keys :as keys]
            [kajero.test-temp :as temp])
  (:import (java.time Instant)))

(def ^:private ^:dynamic *backend* :sqlite)

(use-fixtures :each temp/each (fn [run-test] (doseq [backend [:sqlite :files]]
                                               (binding [*backend* backend]
                                                 (testing (name backend) (run-test))))))

(defn- notebook
  ([] (notebook {}))
  ([opts] (k/notebook (merge (if (= :files *backend*)
                               {:dir (str (temp/temp-dir) "/notes")}
                               {:path (str (temp/temp-dir) "/notes.db")})
                             opts))))

(defmacro ^:private at
  [instant & body]
  `(binding [k/*now* (Instant/parse ~instant)] (let [res# (do ~@body)] res#)))

(defn- refusal
  [f]
  (try (f) nil (catch clojure.lang.ExceptionInfo e (:reason (ex-data e)))))

(def ^:private gotcha
  {:title "Calico v3 is served by CRDs"
   :body "kubectl get apiservices shows Local for v3.projectcalico.org.\nRead the SERVICE column."
   :labels {"kind" "gotcha" "system" "calico"}
   :evidence ["kubectl get apiservices"]
   :actor "claude"})

(deftest an-entry-is-written-and-read-back
  (let [nb (notebook)
        {:keys [entry revision warnings]} (k/write! nb gotcha)
        e (k/entry nb entry)]
    (is (= revision (:revision e)))
    (is (= "Calico v3 is served by CRDs" (:title e)))
    (is (false? (:signed? e)))
    (is (nil? warnings) "the first entry has nothing to compare its labels with")))

(deftest an-entry-needs-an-actor-a-title-and-a-label
  (let [nb (notebook)]
    (is (= :kajero/no-actor (refusal #(k/write! nb (dissoc gotcha :actor)))))
    (is (= :kajero/no-title (refusal #(k/write! nb (assoc gotcha :title " ")))))
    (is (= :kajero/no-labels (refusal #(k/write! nb (assoc gotcha :labels {})))))))

(deftest a-new-label-warns-and-names-what-is-in-use
  (let [nb (notebook)]
    (k/write! nb gotcha)
    (is (= ["new label system=k8s; in use: system=calico (1)"]
           (:warnings (k/write! nb (assoc gotcha :title "x" :labels {"kind" "gotcha" "system" "k8s"})))))
    (is (= ["new label key team; keys in use: kind, system"]
           (:warnings (k/write! nb (assoc gotcha :title "y" :labels {"kind" "gotcha" "team" "sre"})))))))

(deftest a-revision-warns-of-a-new-label
  (let [nb (notebook)
        {:keys [entry revision]} (k/write! nb gotcha)
        labels (assoc (:labels gotcha) "brandnew" "x")
        second-rev (k/revise! nb entry {:base revision :labels labels :actor "claude"})]
    (is (= ["new label key brandnew; keys in use: kind, system"] (:warnings second-rev))
        "compared with the labels in use before the revision")
    (is (nil? (:warnings (k/revise! nb entry {:base (:revision second-rev) :labels labels :actor "claude"})))
        "a label in use is no news")))

(deftest a-write-reports-entries-that-look-the-same
  (let [nb (notebook)
        {first-id :entry} (k/write! nb gotcha)]
    (is (= [{:entry first-id :title (:title gotcha)}]
           (:similar (k/write! nb (assoc gotcha :body "other words")))))))

(deftest a-revision-needs-the-current-revision-as-its-base
  (let [nb (notebook)
        {:keys [entry revision]} (k/write! nb gotcha)
        {second-rev :revision} (k/revise! nb entry {:base revision :body "new body" :actor "seb"})]
    (is (= "new body" (:body (k/entry nb entry))))
    (is (= (:labels gotcha) (:labels (k/entry nb entry))) "what a revision leaves out stays")
    (testing "a writer working from an older revision is refused"
      (is (= :kajero/stale-base (refusal #(k/revise! nb entry {:base revision :body "lost" :actor "claude"})))))
    (is (= second-rev (:revision (k/entry nb entry))))))

(deftest observations-make-the-standing
  (let [nb (notebook)
        {:keys [entry]} (at "2026-11-01T00:00:00Z" (k/write! nb gotcha))]
    (at "2026-11-02T00:00:00Z" (k/observe! nb entry {:outcome "held" :evidence ["kubectl get apiservices"] :actor "claude"}))
    (at "2026-11-03T00:00:00Z" (k/observe! nb entry {:outcome "held" :evidence ["again"] :actor "claude"}))
    (at "2026-11-04T00:00:00Z" (k/observe! nb entry {:outcome "held" :evidence ["mine"] :actor "seb"}))
    (let [standing (at "2026-11-05T00:00:00Z" (:standing (k/entry nb entry)))]
      (is (= 2 (:held standing)) "one actor counts once per window")
      (is (= "2026-11-04T00:00:00Z" (:last-held standing)))
      (is (false? (:disputed? standing))))))

(deftest one-call-observes-several-entries
  (let [nb (notebook)
        ids (vec (for [t ["CoreDNS caches for 30s" "Calico v3 is CRD-backed" "cert-manager issues from ACME"]]
                   (:entry (at "2026-11-01T00:00:00Z" (k/write! nb {:title t :labels {"kind" "fact"} :actor "seb"})))))
        results (at "2026-11-02T00:00:00Z"
                    (k/observe-many! nb {:actor "claude"
                                         :observations [{:entry (ids 0) :outcome "held" :evidence ["book dns"]}
                                                        {:entry (ids 1) :outcome "held" :evidence ["book calico"]}
                                                        {:entry (ids 2) :outcome "failed" :evidence ["ACME is off"]}]}))]
    (testing "three observations yield three observations and three updated standings"
      (is (= ids (mapv :entry results)))
      (is (every? (comp string? :observation) results))
      (is (= [1 1 0] (mapv #(get-in % [:standing :held]) results)))
      (is (= [0 0 1] (mapv #(get-in (k/entry nb %) [:standing :failed]) ids))))
    (testing "each observation is judged on its own, and a refused one does not stop the rest"
      (let [[ok missing no-evidence] (k/observe-many! nb {:actor "claude"
                                                          :observations [{:entry (subs (ids 0) 0 8) :outcome "held"}
                                                                         {:entry "00000000-0000-0000-0000-000000000000" :outcome "held"}
                                                                         {:entry (ids 1) :outcome "failed"}]})]
        (is (= (ids 0) (:entry ok)) "a short id resolves")
        (is (string? (:observation ok)))
        (is (= "no-revision" (:refused missing)))
        (is (= "no-evidence" (:refused no-evidence)))
        (is (= 2 (count (filter #(= :observation (:kind %)) (k/history nb (ids 0))))))
        (is (zero? (get-in (k/entry nb (ids 1)) [:standing :failed])))))
    (testing "the call itself is refused without an actor, without observations, or with too many"
      (is (= :kajero/no-actor (refusal #(k/observe-many! nb {:observations [{:entry (ids 0) :outcome "held"}]}))))
      (is (= :kajero/no-observations (refusal #(k/observe-many! nb {:actor "claude" :observations []}))))
      (is (= :kajero/too-many-observations
             (refusal #(k/observe-many! nb {:actor "claude"
                                            :observations (repeat 501 {:entry (ids 0) :outcome "held"})})))))))

(deftest an-ambiguous-short-id-is-refused-as-its-own-item
  (let [nb (notebook)
        placed! (fn [id]
                  (let [rec {:entry id :seq 1 :base nil :title (str "placed " id) :body "" :labels {"kind" "fact"}
                             :evidence [] :actor "seb" :at "2026-11-01T00:00:00Z"}]
                    (store/append! (:store nb) :revision rec nil)
                    id))
        a (placed! "aaaa0001-0000-4000-8000-000000000001")
        _ (placed! "bbbb0001-0000-4000-8000-000000000001")
        _ (placed! "bbbb0002-0000-4000-8000-000000000002")
        d (placed! "dddd0001-0000-4000-8000-000000000001")
        observed (fn [id] (count (filter #(= :observation (:kind %)) (k/history nb id))))
        [ra rb rd :as results] (k/observe-many! nb {:actor "claude"
                                                    :observations [{:entry a :outcome "held" :evidence ["book"]}
                                                                   {:entry "bbbb" :outcome "held" :evidence ["book"]}
                                                                   {:entry d :outcome "held" :evidence ["book"]}]})]
    (is (= 3 (count results)) "the call answers every item")
    (is (= a (:entry ra)))
    (is (string? (:observation ra)))
    (is (= {:entry "bbbb" :refused "ambiguous-id"} (select-keys rb [:entry :refused])))
    (is (re-find #"fits 2 entries" (:message rb)))
    (is (= d (:entry rd)))
    (is (string? (:observation rd)) "an item after the ambiguous one is recorded")
    (is (= [1 1] [(observed a) (observed d)]))))

(deftest a-failed-observation-disputes-until-a-new-revision-answers
  (let [nb (notebook)
        {:keys [entry revision]} (k/write! nb gotcha)]
    (is (= :kajero/no-evidence (refusal #(k/observe! nb entry {:outcome "failed" :actor "claude"}))))
    (k/observe! nb entry {:outcome "failed" :evidence ["kubectl output shows calico-apiserver"] :actor "claude"})
    (is (true? (get-in (k/entry nb entry) [:standing :disputed?])))
    (k/revise! nb entry {:base revision :body "depends on the Calico version" :actor "claude"})
    (is (false? (get-in (k/entry nb entry) [:standing :disputed?])) "the new revision starts with a clean record")))

(deftest an-unconfirmed-fact-goes-stale
  (let [nb (notebook)
        {:keys [entry]} (at "2026-01-01T00:00:00Z" (k/write! nb (assoc gotcha :labels {"kind" "fact"})))]
    (is (false? (at "2026-03-01T00:00:00Z" (get-in (k/entry nb entry) [:standing :stale?]))))
    (is (true? (at "2026-05-01T00:00:00Z" (get-in (k/entry nb entry) [:standing :stale?]))))
    (at "2026-05-02T00:00:00Z" (k/observe! nb entry {:outcome "held" :evidence ["checked"] :actor "seb"}))
    (is (false? (at "2026-05-03T00:00:00Z" (get-in (k/entry nb entry) [:standing :stale?]))))))

(deftest search-uses-the-tik-where-grammar
  (let [nb (notebook)
        {calico :entry} (k/write! nb gotcha)
        {dns :entry} (k/write! nb {:title "CoreDNS caches for 30s" :labels {"kind" "fact" "system" "dns"}
                                   :actor "seb"})
        ids #(set (map :entry (k/search nb %)))]
    (is (= #{calico dns} (ids "")))
    (is (= #{calico} (ids "label:system=calico")))
    (is (= #{dns} (ids "label:kind and not label:system=calico")))
    (is (= #{dns} (ids "actor=seb")))
    (is (= #{calico} (ids "~apiservices")))
    (is (= #{calico dns} (ids "unsigned")))
    (is (= :select/bad-term (refusal #(k/search nb "stage=:blocked"))))))

(deftest an-alternation-matches-entries-holding-any-of-its-terms
  (let [nb (notebook)
        {calico :entry} (k/write! nb gotcha)
        {dns :entry} (k/write! nb {:title "CoreDNS caches for 30s" :labels {"kind" "fact" "system" "dns"}
                                   :actor "seb"})
        {both :entry} (k/write! nb {:title "CoreDNS and Calico together" :labels {"kind" "fact"}
                                    :actor "seb"})
        ids #(set (map :entry (k/search nb %)))]
    (testing "a two-alternative selector returns the union of what each term returns alone"
      (is (= (into (ids "~apiservices") (ids "~coredns")) (ids "~apiservices|~coredns")))
      (is (= #{calico dns both} (ids "apiservices|coredns"))))
    (testing "an alternation is one term among the ANDed ones"
      (is (= #{dns both} (ids "label:kind=fact coredns|apiservices")))
      (is (= #{calico both} (ids "label:system=calico|calico"))))
    (testing "`not` negates the whole alternation"
      (is (= #{calico} (ids "not coredns|together"))))
    (testing "an entry matching more alternatives ranks first"
      (is (= both (:entry (first (k/search nb "coredns|calico"))))))
    (testing "an empty alternative or a data term inside one is refused"
      (is (= :select/bad-term (refusal #(k/search nb "coredns|"))))
      (is (= :select/bad-term (refusal #(k/search nb "|coredns"))))
      (is (= :select/bad-term (refusal #(k/search nb "coredns|data:host")))))))

(deftest a-coverage-record-says-which-question-was-asked
  (let [nb (notebook)
        survey {:question "Which fahrplan hosts answer AAAA?" :population "the 41 hosts in fahrplan's DNS zone"
                :method "gumshoe book dns/records over every host" :asked "2026-11-23"}
        {answer :entry} (k/write! nb {:title "fahrplan hosts have no AAAA records" :actor "seb"
                                      :body "The zone's coverage of IPv6 is nil."
                                      :labels {"kind" "fact" "component" "dns"}})
        {coverage :entry} (k/write! nb {:title "Surveyed: AAAA records of the fahrplan hosts" :actor "seb"
                                        :labels {"kind" "coverage" "component" "dns"} :data survey})
        ids #(set (map :entry (k/search nb %)))]
    (testing "the coverage term retrieves the coverage records for a subject whose answer entries exist"
      (is (= #{answer coverage} (ids "label:component=dns")))
      (is (= #{coverage} (ids "coverage label:component=dns")))
      (is (= #{answer} (ids "not coverage label:component=dns"))))
    (testing "a coverage record names its question, population, method and date"
      (doseq [k (keys survey)]
        (is (= :kajero/bad-coverage
               (refusal #(k/write! nb {:title "incomplete survey" :actor "seb"
                                       :labels {"kind" "coverage" "component" "dns"} :data (dissoc survey k)})))
            (str "without " k)))
      (is (= :kajero/bad-coverage
             (refusal #(k/write! nb {:title "undated survey" :actor "seb" :labels {"kind" "coverage"}
                                     :data (assoc survey :asked "last week")}))))
      (is (= :kajero/bad-coverage
             (refusal #(k/revise! nb coverage {:base (:revision (k/entry nb coverage)) :actor "seb"
                                               :data (dissoc survey :method)})))))))

(deftest a-superseded-entry-is-selectable
  (let [nb (notebook)
        {old :entry} (k/write! nb gotcha)
        {new :entry} (k/write! nb (assoc gotcha :title "Calico v3 depends on the version"))]
    (k/link! nb {:source new :type "supersedes" :target old :actor "claude"})
    (is (= [old] (map :entry (k/search nb "superseded"))))
    (is (= :kajero/bad-link (refusal #(k/link! nb {:source new :type "likes" :target old :actor "claude"}))))))

(deftest history-lists-every-record-with-its-hash
  (let [nb (notebook)
        {:keys [entry revision]} (k/write! nb gotcha)]
    (k/observe! nb entry {:outcome "held" :evidence ["x"] :actor "seb"})
    (let [h (k/history nb entry)]
      (is (= [:revision :observation] (map :kind h)))
      (is (= revision (:hash (first h)))))))

;; ---------------------------------------------------------------- signing

(def ^:private keypair keys/keypair)

(deftest a-required-notebook-takes-only-verified-signatures
  (when-let [{:keys [key actors]} (keypair "claude")]
    (let [nb (notebook {:signing :required :actors actors})]
      (is (= :kajero/unsigned (refusal #(k/write! nb gotcha))))
      (let [{:keys [entry]} (k/write! nb (assoc gotcha :key key))]
        (is (true? (:signed? (k/entry nb entry))))
        (is (= #{} (set (map :entry (k/search nb "unsigned"))))))
      (testing "a key the actors file does not give to that actor"
        (is (= :kajero/bad-signature (refusal #(k/write! nb (assoc gotcha :actor "seb" :key key)))))))))

(deftest an-optional-notebook-takes-both
  (when-let [{:keys [key actors]} (keypair "claude")]
    (let [nb (notebook {:actors actors})]
      (is (false? (:signed? (k/entry nb (:entry (k/write! nb gotcha))))))
      (is (true? (:signed? (k/entry nb (:entry (k/write! nb (assoc gotcha :title "z" :key key))))))))))

(defn- forged!
  "Appends a first revision to the notebook's store directly, signed by
   `key` whatever the actors file says, as a git pull or a hand copy
   would place it; returns its entry id."
  [nb key r]
  (let [id (str (random-uuid))
        rec (merge {:entry id :seq 1 :base nil :body "" :labels {"kind" "fact"} :evidence []
                    :actor "claude" :at "2026-11-26T00:00:00Z"}
                   r)]
    (store/append! (:store nb) :revision rec (when key (record/sign key rec)))
    id))

(deftest signatures-read-as-verified-unsigned-or-bad
  (when-let [{:keys [key actors]} (keypair "claude")]
    (let [nb (notebook {:actors actors})
          {good :entry} (k/write! nb (assoc gotcha :key key))
          {unsigned :entry} (k/write! nb (assoc gotcha :title "no key"))
          foreign (forged! nb (keys/key-file) {:title "a key the actors file does not name"})
          tampered (let [rec {:entry (str (random-uuid)) :seq 1 :base nil :title "tampered" :body "as signed"
                              :labels {"kind" "fact"} :evidence [] :actor "claude" :at "2026-11-26T00:00:00Z"}]
                     (store/append! (:store nb) :revision (assoc rec :body "changed after signing")
                                    (record/sign key rec))
                     (:entry rec))
          ids #(set (map :entry (k/search nb %)))]
      (testing "the entry carries the state and signed? means verified"
        (is (= [:verified true] ((juxt :signature :signed?) (k/entry nb good))))
        (is (= [:unsigned false] ((juxt :signature :signed?) (k/entry nb unsigned))))
        (is (= [:bad-signature false] ((juxt :signature :signed?) (k/entry nb foreign))))
        (is (= [:bad-signature false] ((juxt :signature :signed?) (k/entry nb tampered)))))
      (testing "selector terms"
        (is (= #{unsigned} (ids "unsigned")))
        (is (= #{foreign tampered} (ids "bad-signature")))
        (is (= #{unsigned foreign tampered} (ids "unverified")))
        (is (= #{good} (ids "not unverified")))
        (is (= #{good unsigned} (ids "not bad-signature")))
        (is (= #{unsigned foreign} (ids "unsigned|~actors"))))
      (testing "search summaries carry the state"
        (is (= {good :verified unsigned :unsigned foreign :bad-signature tampered :bad-signature}
               (into {} (map (juxt :entry :signature)) (k/search nb "")))))
      (testing "the history judges every record"
        (k/observe! nb good {:outcome "held" :evidence ["checked"] :actor "claude" :key key})
        (is (= [[:revision :verified] [:observation :verified]]
               (map (juxt :kind :signature) (k/history nb good))))))))

(deftest removing-an-actor-turns-its-entries-unverified
  (when-let [{:keys [key actors]} (keypair "claude")]
    (let [nb (notebook {:actors actors})
          {:keys [entry]} (k/write! nb (assoc gotcha :key key))]
      (is (= :verified (:signature (k/entry nb entry))))
      (spit actors "")
      (is (= :bad-signature (:signature (k/entry nb entry))))
      (is (= #{entry} (set (map :entry (k/search nb "bad-signature"))))))))

(deftest a-record-signed-over-the-legacy-rendering-reads-as-verified
  (when-let [{:keys [key actors]} (keypair "claude")]
    (let [nb (notebook {:actors actors})
          rec {:entry (str (random-uuid)) :seq 1 :base nil :title "legacy" :body "" :labels {"kind" "fact"}
               :evidence [] :actor "claude" :at "2026-11-26T00:00:00Z" :data {:a/x 1 :a/y 2}}
          sig (briko.ssh-sign/sign-bytes key (record/legacy-bytes rec) record/signature-namespace)]
      (store/append! (:store nb) :revision rec sig)
      (is (= :verified (:signature (k/entry nb (:entry rec)))))
      (is (empty? (k/search nb "unverified"))))))

(deftest verifying-the-current-revisions-ahead-fills-the-cache
  (when-let [{:keys [key actors]} (keypair "claude")]
    (let [nb (notebook {:actors actors})]
      (dotimes [i 3] (k/write! nb (assoc gotcha :title (str "e" i) :key key)))
      (k/write! nb (assoc gotcha :title "unsigned"))
      (is (= 4 (k/verify-current! nb)))
      (let [calls (atom 0)
            nb (update nb :verifier (fn [v] (assoc v :check (fn [& args] (swap! calls inc)
                                                              (apply (:check v) args)))))]
        (is (= 3 (count (k/search nb "not unverified"))))
        (is (zero? @calls))))))

(deftest a-background-verification-ends-and-never-blocks
  (when-let [{:keys [key actors]} (keypair "claude")]
    (let [nb (notebook {:actors actors})]
      (k/write! nb (assoc gotcha :key key))
      (let [t (k/verify-in-background! nb)]
        (is (.isDaemon t))
        (.join t 30000)
        (is (not (.isAlive t)))))))

(deftest a-revision-number-lands-once-whoever-writes-it
  (let [nb (notebook)
        {:keys [entry]} (k/write! nb gotcha)
        rec {:entry entry :seq 2 :base (record/hash-of (k/current nb entry)) :title "a" :labels {"kind" "fact"}
             :actor "claude" :at "2026-11-21T00:00:00Z"}]
    (store/append! (:store nb) :revision rec nil)
    (is (= :kajero/stale-base (refusal #(store/append! (:store nb) :revision (assoc rec :title "b") nil))))
    (is (= "a" (:title (k/entry nb entry))))))

(deftest flat-files-are-plain-edn
  (when (= :files *backend*)
    (let [dir (str (temp/temp-dir) "/notes")
          nb (k/notebook {:dir dir})
          {:keys [entry revision]} (k/write! nb gotcha)]
      (is (= "Calico v3 is served by CRDs"
             (:title (read-string (slurp (io/file dir "entries" entry "revisions" (str revision ".edn"))))))))))

(deftest temp-files-stay-out-of-the-repository
  (is (not (.exists (io/file "notes.db")))))

(deftest links-are-selectable
  (let [nb (notebook)
        hub (:entry (k/write! nb gotcha))
        a (:entry (k/write! nb (assoc gotcha :title "a")))
        b (:entry (k/write! nb (assoc gotcha :title "b")))
        c (:entry (k/write! nb (assoc gotcha :title "c")))
        lone (:entry (k/write! nb (assoc gotcha :title "lone")))
        ids #(set (map :entry (k/search nb %)))]
    (k/link! nb {:source a :type "see-also" :target hub :actor "claude"})
    (k/link! nb {:source hub :type "see-also" :target b :actor "claude"})
    (k/link! nb {:source c :type "supersedes" :target hub :actor "claude"})
    (testing "link=<id> picks the entries linked to it, in either direction, not itself"
      (is (= #{a b c} (ids (str "link=" hub)))))
    (testing "an eight-character prefix names the entry as it does elsewhere"
      (is (= #{a b c} (ids (str "link=" (subs hub 0 8))))))
    (testing "link:<type>=<id> narrows to one type"
      (is (= #{a b} (ids (str "link:see-also=" hub))))
      (is (= #{c} (ids (str "link:supersedes=" hub))))
      (is (= #{} (ids (str "link:contradicts=" hub)))))
    (testing "the term composes with not, and an entry without links matches nothing"
      (is (= #{hub lone} (ids (str "not link=" hub))))
      (is (= #{} (ids (str "link=" lone)))))
    (testing "an unknown link type or a too-short id is a bad term"
      (is (= :select/bad-term (refusal #(k/search nb (str "link:likes=" hub)))))
      (is (= :select/bad-term (refusal #(k/search nb "link=abc")))))))

(deftest an-entry-is-found-by-a-path-it-names
  (let [nb (notebook)
        short (:entry (k/write! nb (assoc gotcha :title "issuer"
                                          :body "derived in `templates/_cert-issuer.tpl`")))
        long (:entry (k/write! nb (assoc gotcha :title "issuer, full"
                                         :body "see helm-charts/cluster-info/templates/_cert-issuer.tpl")))
        cited (:entry (k/write! nb (assoc gotcha :title "in evidence" :body "no path here"
                                          :evidence ["helm-charts/cluster-info/templates/_cert-issuer.tpl@abc123"])))
        other (:entry (k/write! nb (assoc gotcha :title "other" :body "templates/_helpers.tpl")))
        ids #(set (map :entry (k/search nb %)))]
    (is (= #{short long cited} (ids "path=helm-charts/cluster-info/templates/_cert-issuer.tpl")))
    (is (= #{short long cited} (ids "path=_cert-issuer.tpl")))
    (is (= #{other} (ids "path=_helpers.tpl")))
    (is (= #{other} (ids "label:kind not path=_cert-issuer.tpl")))
    (is (= :select/bad-term (refusal #(k/search nb "path="))))))

(deftest a-later-observation-corrects-an-earlier-one
  (let [nb (notebook)
        {:keys [entry]} (at "2026-11-01T00:00:00Z" (k/write! nb gotcha))
        {wrong :observation} (at "2026-11-02T00:00:00Z"
                                 (k/observe! nb entry {:outcome "failed" :actor "claude"
                                                       :evidence ["staging issuer: the ConfigMap is missing"]}))]
    (is (true? (get-in (k/entry nb entry) [:standing :disputed?])))
    (testing "the correction replaces the earlier verdict in the standing"
      (let [{fix :observation} (at "2026-11-03T00:00:00Z"
                                   (k/observe! nb entry {:outcome "held" :corrects wrong :actor "claude"
                                                         :evidence ["environment=prod was passed instead of production"]}))
            e (at "2026-11-04T00:00:00Z" (k/entry nb entry))]
        (is (false? (get-in e [:standing :disputed?])))
        (is (= 1 (get-in e [:standing :held])))
        (testing "a reader of the entry sees what was corrected, by what, and why"
          (is (= [{:observation wrong :outcome "failed" :corrected-by fix :correction "held"
                   :evidence ["environment=prod was passed instead of production"]}]
                 (mapv #(select-keys % [:observation :outcome :corrected-by :correction :evidence])
                       (:corrections e)))))
        (testing "history keeps both and marks the corrected one"
          (let [obs (filter #(= :observation (:kind %)) (k/history nb entry))]
            (is (= 2 (count obs)))
            (is (= fix (:corrected-by (first (filter #(= wrong (:hash %)) obs)))))
            (is (= wrong (:corrects (first (filter #(= fix (:hash %)) obs)))))))))))

(deftest an-observation-can-be-withdrawn
  (let [nb (notebook)
        {:keys [entry]} (k/write! nb gotcha)
        {held :observation} (k/observe! nb entry {:outcome "held" :evidence ["read it"] :actor "claude"})]
    (is (= 1 (get-in (k/entry nb entry) [:standing :held])))
    (testing "withdrawn needs the observation it withdraws and evidence"
      (is (= :kajero/bad-outcome (refusal #(k/observe! nb entry {:outcome "withdrawn" :evidence ["x"] :actor "claude"}))))
      (is (= :kajero/no-evidence (refusal #(k/observe! nb entry {:outcome "withdrawn" :corrects held :actor "claude"})))))
    (k/observe! nb entry {:outcome "withdrawn" :corrects held :evidence ["reading is not a check"] :actor "claude"})
    (is (zero? (get-in (k/entry nb entry) [:standing :held])))
    (is (= {:outcome "held" :correction "withdrawn"}
           (select-keys (first (:corrections (k/entry nb entry))) [:outcome :correction])))))

(deftest a-correction-names-an-observation-of-this-entry-once
  (let [nb (notebook)
        {a :entry} (k/write! nb gotcha)
        {b :entry} (k/write! nb (assoc gotcha :title "b"))
        {obs :observation} (k/observe! nb a {:outcome "held" :evidence ["x"] :actor "claude"})]
    (is (= :kajero/no-observation (refusal #(k/observe! nb b {:outcome "held" :corrects obs :evidence ["y"] :actor "claude"}))))
    (is (= :kajero/no-observation (refusal #(k/observe! nb a {:outcome "held" :corrects "sha256-00" :evidence ["y"] :actor "claude"}))))
    (k/observe! nb a {:outcome "failed" :corrects obs :evidence ["y"] :actor "claude"})
    (is (= :kajero/already-corrected
           (refusal #(k/observe! nb a {:outcome "held" :corrects obs :evidence ["z"] :actor "claude"}))))))

;; ------------------------------------------------------------ findability

(deftest a-missed-observation-names-the-selector-that-did-not-find-the-entry
  (let [nb (notebook)
        {:keys [entry]} (k/write! nb gotcha)]
    (is (= :kajero/no-selector (refusal #(k/observe! nb entry {:outcome "missed" :actor "claude"}))))
    (is (= :kajero/no-selector (refusal #(k/observe! nb entry {:outcome "missed" :selector "  " :actor "claude"}))))
    (is (= :select/bad-term (refusal #(k/observe! nb entry {:outcome "missed" :selector "label:" :actor "claude"}))))
    (is (= :kajero/bad-selector
           (refusal #(k/observe! nb entry {:outcome "held" :selector "calico" :evidence ["x"] :actor "claude"})))
        "only a missed observation carries a selector")
    (is (empty? (filter #(= :observation (:kind %)) (k/history nb entry))))))

(deftest a-missed-observation-leaves-the-standing-alone
  (let [nb (notebook)
        {:keys [entry]} (at "2026-01-01T00:00:00Z" (k/write! nb (assoc gotcha :labels {"kind" "fact"})))
        before (at "2026-05-01T00:00:00Z" (:standing (k/entry nb entry)))]
    (at "2026-04-30T00:00:00Z" (k/observe! nb entry {:outcome "missed" :selector "etherpad lernraum" :actor "claude"}))
    (at "2026-04-30T00:00:00Z" (k/observe! nb entry {:outcome "missed" :selector "~wildcard" :actor "seb"}))
    (let [after (at "2026-05-01T00:00:00Z" (:standing (k/entry nb entry)))]
      (is (= before after) "held, failed, disputed and stale are what they were")
      (is (= {:held 0 :failed 0 :disputed? false :stale? true}
             (select-keys after [:held :failed :disputed? :stale?]))))
    (is (empty? (k/search nb "disputed")))))

(deftest standing-derivation-ignores-missed-observations
  (let [rev {:at "2026-11-01T00:00:00Z" :labels {"kind" "fact"}}
        held {:outcome "held" :actor "claude" :at "2026-11-02T00:00:00Z"}
        missed {:outcome "missed" :selector "etherpad" :actor "seb" :at "2026-11-03T00:00:00Z"}
        now (Instant/parse "2026-11-04T00:00:00Z")]
    (is (= (standing/derive-standing rev [held] now)
           (standing/derive-standing rev [held missed] now)))))

(deftest the-missed-term-selects-entries-a-search-did-not-find
  (let [nb (notebook)
        {:keys [entry revision]} (k/write! nb gotcha)
        {other :entry} (k/write! nb (assoc gotcha :title "CoreDNS caches for 30s"))]
    (k/observe! nb other {:outcome "held" :evidence ["dig"] :actor "claude"})
    (is (empty? (k/search nb "missed")))
    (k/observe! nb entry {:outcome "missed" :selector "label:system=k8s apiserver" :actor "claude"})
    (is (= [entry] (map :entry (k/search nb "missed"))))
    (is (= [other] (map :entry (k/search nb "not missed"))))
    (testing "the entry lists the selectors that missed it, for whoever adds the words"
      (is (= [{:selector "label:system=k8s apiserver" :actor "claude"}]
             (mapv #(select-keys % [:selector :actor]) (:missed (k/entry nb entry)))))
      (is (not (contains? (k/entry nb other) :missed))))
    (testing "history keeps the selector"
      (is (= ["label:system=k8s apiserver"]
             (keep :selector (k/history nb entry)))))
    (testing "a revision with better words answers it"
      (k/revise! nb entry {:base revision :title "Calico v3 is served by CRDs, not the apiserver" :actor "claude"})
      (is (empty? (k/search nb "missed")))
      (is (not (contains? (k/entry nb entry) :missed))))))

(deftest a-missed-observation-can-be-withdrawn
  (let [nb (notebook)
        {:keys [entry]} (k/write! nb gotcha)
        {obs :observation} (k/observe! nb entry {:outcome "missed" :selector "calico" :actor "claude"})]
    (k/observe! nb entry {:outcome "withdrawn" :corrects obs :evidence ["the selector had a typo"] :actor "claude"})
    (is (empty? (k/search nb "missed")))))

(deftest a-missed-observation-is-signed-like-any-other
  (when-let [{:keys [key actors]} (keypair "claude")]
    (let [nb (notebook {:signing :required :actors actors})
          {:keys [entry]} (k/write! nb (assoc gotcha :key key))]
      (is (= :kajero/unsigned (refusal #(k/observe! nb entry {:outcome "missed" :selector "calico" :actor "claude"}))))
      (k/observe! nb entry {:outcome "missed" :selector "calico" :actor "claude" :key key})
      (is (= [true] (map :signed? (filter #(= :observation (:kind %)) (k/history nb entry)))))
      (is (= [entry] (map :entry (k/search nb "missed")))))))

;; ------------------------------------------------------- partial revisions

(def ^:private hub
  {:hosts [{:name "w-1" :cpus 8 :tags ["a"]}
           {:name "w-2" :cpus 8 :zone "x"}
           {:name "w-2" :cpus 4 :zone "y"}]
   :note "x"
   :none nil
   :ports '(80 443)
   :seen #{1}})

(def ^:private rows
  [{:id "q1" :status "open"} {:id "q2" :status "open"}])

(deftest a-data-patch-changes-the-data-by-position
  (doseq [[op expected]
          {[:assoc [:hosts 0 :cpus] 16] (assoc-in hub [:hosts 0 :cpus] 16)
           [:assoc [:hosts 0 :disk] 1] (assoc-in hub [:hosts 0 :disk] 1)
           [:assoc [:new] {:a 1}] (assoc hub :new {:a 1})
           [:assoc [:hosts 3] {:name "w-3"}] (update hub :hosts conj {:name "w-3"})
           [:assoc [:none] 1] (assoc hub :none 1)
           [:dissoc [:note]] (dissoc hub :note)
           [:dissoc [:none]] (dissoc hub :none)
           [:dissoc [:hosts 1]] (update hub :hosts (fn [[a _ c]] [a c]))
           [:dissoc [:hosts 0 :tags 0]] (assoc-in hub [:hosts 0 :tags] [])
           [:append [:hosts] {:name "w-3"}] (update hub :hosts conj {:name "w-3"})
           [:append [:absent] 1] (assoc hub :absent [1])
           [:append [:none] 1] (assoc hub :none [1])
           [:append [:hosts 3] 1] (update hub :hosts conj [1])}]
    (is (= expected (k/patch-data hub [op])) (pr-str op)))
  (testing "an entry without data starts with a map"
    (is (= {:a 1} (k/patch-data nil [[:assoc [:a] 1]])))
    (is (= {:a [1]} (k/patch-data nil [[:append [:a] 1]]))))
  (testing "operations apply in order, each to what the one before it left"
    (is (= {:a {:b [1 2]}}
           (k/patch-data nil [[:assoc [:a] {}] [:append [:a :b] 1] [:append [:a :b] 2]]))))
  (testing "no operation changes nothing"
    (is (= hub (k/patch-data hub [])))))

(deftest a-data-patch-names-a-row-by-its-values
  (testing "in a nested vector"
    (is (= (assoc-in hub [:hosts 0 :cpus] 16)
           (k/patch-data hub [[:assoc [:hosts {:name "w-1"} :cpus] 16]])))
    (is (= (assoc-in hub [:hosts 0] {:name "w-9"})
           (k/patch-data hub [[:assoc [:hosts {:name "w-1"}] {:name "w-9"}]])))
    (is (= (update hub :hosts subvec 1)
           (k/patch-data hub [[:dissoc [:hosts {:name "w-1"}]]])))
    (is (= (assoc-in hub [:hosts 0 :tags] ["a" "x"])
           (k/patch-data hub [[:append [:hosts {:name "w-1"} :tags] "x"]]))))
  (testing "in data that is itself a vector"
    (is (= [{:id "q1" :status "done"}]
           (k/patch-data rows [[:assoc [{:id "q1"} :status] "done"] [:dissoc [{:id "q2"}]]]))))
  (testing "at more than one depth"
    (is (= [{:id 1 :rows [{:id 2 :v 3}]}]
           (k/patch-data [{:id 1 :rows [{:id 2}]}] [[:assoc [{:id 1} :rows {:id 2} :v] 3]]))))
  (testing "every pair counts, so two of them single out one of two rows"
    (is (= (assoc-in hub [:hosts 2 :cpus] 1)
           (k/patch-data hub [[:assoc [:hosts {:name "w-2" :zone "y"} :cpus] 1]]))))
  (testing "elements that are no maps are no rows"
    (is (= ["s" {:id 1 :v 2}] (k/patch-data ["s" {:id 1}] [[:assoc [{:id 1} :v] 2]]))))
  (testing "where the data holds a map, a map is a plain key"
    (is (= {{:a 1} 3} (k/patch-data {{:a 1} 2} [[:assoc [{:a 1}] 3]])))))

(deftest the-empty-path-appends-to-the-data-itself
  (is (= (conj rows {:id "q3"}) (k/patch-data rows [[:append [] {:id "q3"}]])))
  (is (= [{:id "q1"}] (k/patch-data nil [[:append [] {:id "q1"}]])))
  (doseq [d [{} '(1) "text"]]
    (is (= :kajero/bad-patch (refusal #(k/patch-data d [[:append [] 1]]))) (pr-str d)))
  (is (= :kajero/bad-patch (refusal #(k/patch-data rows [[:assoc [] 1]]))))
  (is (= :kajero/bad-patch (refusal #(k/patch-data rows [[:dissoc []]])))))

(deftest a-data-patch-that-does-not-fit-is-refused
  (doseq [[d op]
          [[hub [:assoc [:hosts 5 :cpus] 1]]
           [hub [:assoc [:hosts 3 :cpus] 1]]
           [hub [:assoc [:hosts 4] 1]]
           [hub [:assoc [:hosts -1] 1]]
           [hub [:assoc [:hosts 4294967296 :cpus] 1]]
           [hub [:assoc [:hosts :first :cpus] 1]]
           [hub [:assoc [:hosts :first] 1]]
           [hub [:assoc [:ports 0] 1]]
           [hub [:assoc [:ports 0 :x] 1]]
           [hub [:assoc [:seen 1] 1]]
           [hub [:assoc [:note 0] 1]]
           [hub [:assoc [:note 0 :x] 1]]
           [hub [:assoc [:hostz 0 :cpus] 1]]
           [hub [:assoc [:none :x] 1]]
           [hub [:append [:hostz :tags] 1]]
           [hub [:append [:note] 1]]
           [hub [:append [:ports] 1]]
           [hub [:dissoc [:absent]]]
           [hub [:dissoc [:hosts 3]]]
           [hub [:dissoc [:note] 1 2]]
           [hub [:assoc [:hosts {:name "w-9"} :cpus] 1]]
           [hub [:assoc [:hosts {:name "w-9"}] 1]]
           [hub [:assoc [:hosts {:name "w-2"} :cpus] 1]]
           [hub [:assoc [:hosts {} :cpus] 1]]
           [[{:id 1}] [:assoc [{} :v] 1]]
           [[{:id 1}] [:assoc [{:tag nil} :v] 1]]
           [nil [:assoc [0] 1]]
           [nil [:append [0] 1]]
           [nil [:assoc [{:id 1}] 1]]
           [nil [:assoc [:a :b] 1]]
           [nil [:dissoc [:a]]]
           [hub [:assoc [:note]]]
           [hub [:assoc [:note] 1 2]]
           [hub [:append [:hosts]]]
           [hub [:assoc :note 1]]
           [hub [:assoc '(:note) 1]]
           [hub [:frob [:note] 1]]
           [hub []]
           [hub '(:assoc [:note] 1)]
           [hub nil]]]
    (is (= :kajero/bad-patch (refusal #(k/patch-data d [op]))) (pr-str d op)))
  (doseq [patch [nil {} '([:dissoc [:note]]) "x"]]
    (is (= :kajero/bad-patch (refusal #(k/patch-data hub patch))) (pr-str patch))))

(deftest a-patch-refusal-names-the-operation-and-the-place
  (let [message (fn [patch] (try (k/patch-data hub patch) nil (catch Exception e (ex-message e))))
        no-row (message [[:dissoc [:note]] [:assoc [:hosts {:name "w-9"} :cpus] "s3cret"]])]
    (is (str/starts-with? no-row "data patch operation 1 (:assoc [:hosts {:name \"w-9\"} :cpus]): "))
    (is (str/includes? no-row "no row"))
    (is (str/ends-with? no-row "at [:hosts]"))
    (is (str/includes? (message [[:assoc [:hosts {:name "w-2"} :cpus] 1]]) "2 rows"))
    (is (str/includes? (message [[:assoc [:hosts {} :cpus] 1]]) "empty map"))
    (doseq [op [[:assoc [:note] "s3cret" 1] [:assoc "s3cret"] [:assoc "s3cret" 1] ["s3cret"] "s3cret"
                [:frob [:note] "s3cret"] [:append [:note] "s3cret"]]]
      (is (str/starts-with? (message [op]) "data patch operation 0") (pr-str op))
      (is (not (str/includes? (message [op]) "s3cret")) (pr-str op)))))

(deftest body-edits-apply-in-order-before-the-appended-text
  (is (= "one 2 three\nfour" (k/edit-body "one two three" [{:old "two" :new "zwei"} {:old "zwei" :new "2"}] "\nfour")))
  (is (= "one  three" (k/edit-body "one two three" [{:old "two" :new ""}] "")))
  (is (= "text" (k/edit-body nil [] "text")))
  (doseq [[edits append]
          [[[{:old "absent" :new "x"}] ""]
           [[{:old "o" :new "x"}] ""]
           [[{:old "" :new "x"}] ""]
           [[{:old :two :new "x"}] ""]
           [[{:new "x"}] ""]
           [[{:old "two"}] ""]
           [[{:old "two" :new nil}] ""]
           [["two"] ""]
           [{:old "two" :new "x"} ""]
           ['({:old "two" :new "x"}) ""]
           [nil ""]
           [[] nil]
           [[] 1]]]
    (is (= :kajero/bad-edit (refusal #(k/edit-body "one two three" edits append))) (pr-str edits append))))

(deftest a-refused-partial-revision-writes-nothing
  (let [nb (notebook)
        {:keys [entry revision]} (k/write! nb (assoc gotcha :data hub))
        before (k/history nb entry)
        revise #(k/revise! nb entry (merge {:base revision :actor "claude"} %))]
    (doseq [[reason change]
            [[:kajero/bad-patch {:data-patch [[:dissoc [:note]] [:assoc [:hosts 9 :cpus] 1]]}]
             [:kajero/bad-patch {:data-patch nil}]
             [:kajero/bad-patch {:data-patch [] :data {}}]
             [:kajero/bad-edit {:body-edits nil}]
             [:kajero/bad-edit {:body-append nil}]
             [:kajero/bad-edit {:body-append "x" :body "y"}]]]
      (is (= reason (refusal #(revise change))) (pr-str change)))
    (is (= revision (:revision (k/entry nb entry))))
    (is (= before (k/history nb entry)))))

(deftest an-entry-without-data-starts-a-vector-by-an-append
  (let [nb (notebook)
        {:keys [entry revision]} (k/write! nb gotcha)]
    (k/revise! nb entry {:base revision :actor "claude" :data-patch [[:append [] {:id "q1"}]]})
    (is (= [{:id "q1"}] (:data (k/entry nb entry))))
    (is (= (:body gotcha) (:body (k/entry nb entry))))))
