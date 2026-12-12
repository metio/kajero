;; SPDX-FileCopyrightText: The kajero Authors
;; SPDX-License-Identifier: AGPL-3.0-or-later
(ns kajero.tik-store-test
  "kajero.tik/store-lookup against tik stores built in the test with tik's
   own CLI, run in process: one file-backed, one SQLite-backed. No test
   here reads a store outside its temp directory or talks to a server."
  (:require [briko.clock.fake :as fake]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.java.shell :as sh]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing use-fixtures]]
            [kajero.core :as k]
            [kajero.test-keys :as tk]
            [kajero.test-temp :as temp]
            [kajero.tik :as tik]
            [tik.api :as api]
            [tik.cli :as cli]))

(use-fixtures :each temp/each)

(def ^:private definition
  '{:process/id :citation
    :process/version 1
    :process/guard-vocab 1
    :process/facts {[:commit] [:string {:min 7}]
                    [:note] [:string {:min 1}]}
    :process/stages [{:stage/id :opened :guards []}
                     {:stage/id :done :after [:opened] :guards [[:fact [:commit]]]}]})

(defn- run [root & args]
  (with-redefs-fn {(requiring-resolve 'tik.cli-core/root) (constantly (str root))}
    #(cli/run-argv (mapv str args))))

(defn- tik! [root & args]
  (let [r (apply run root args)]
    (when-not (zero? (:exit r))
      (throw (ex-info (str "tik " (first args) " failed: " (:err r)) r)))
    (:out r)))

(defn- signed [key] ["--actor" "seb" "--key" (str key)])

(defn- new-ticket! [root key title]
  (str/trim (first (str/split-lines (apply tik! root "new" "citation" "--title" title (signed key))))))

(defn- built-store
  "A tik store on `backend` (:file or :sqlite) with a ticket at :done, one
   at :opened, and the key that signed them; nil without ssh-keygen."
  [backend]
  (when-let [key (tk/key-file)]
    (let [root (io/file (temp/temp-dir) "tik")]
      (io/make-parents (io/file root "processes" "x"))
      (spit (io/file root "processes" "citation.edn") (pr-str definition))
      (.mkdirs (io/file root "tickets"))
      (tik! root "actor" "add" "seb" (str key ".pub"))
      (let [done (new-ticket! root key "a finished ticket")
            open (new-ticket! root key "an open ticket")]
        (apply tik! root "set" done "commit=abcdef1" (signed key))
        (when (= :sqlite backend)
          (tik! root "store" "migrate" "--to" "sqlite"))
        {:root (str root) :key key :done done :open open}))))

(defn- old-status
  "What kajero showed for a ticket before tik.api: the output `out` of
   `tik status <id> --edn`, read and mapped as the subprocess lookup did."
  [out id]
  (let [s (edn/read-string {:default (fn [_ v] v)} out)]
    {:ticket id
     :title (:title s)
     :current (mapv name (:current s))
     :process (some-> (get-in s [:rules :process]) name)
     :verification :verified}))

(defn- lookup
  "A lookup of `root` that verifies in the calling thread, so a test of
   what a verdict shows reads it at once."
  [root & [opts]]
  (tik/store-lookup root (merge {:verify :sync} opts)))

(defn- tik-on-path? []
  (some #(.canExecute (io/file % "tik"))
        (str/split (or (System/getenv "PATH") "") (re-pattern java.io.File/pathSeparator))))

(defn- with-store
  "Calls `f` with a store built on `backend`, or skips without ssh-keygen."
  [backend f]
  (if-let [store (built-store backend)]
    (f store)
    (println "skipped: no ssh-keygen")))

(deftest the-lookup-shows-what-tik-status-showed
  (doseq [backend [:file :sqlite]]
    (testing (name backend)
      (with-store backend (fn [{:keys [root done open]}]
                            (let [l (lookup root)]
                              (doseq [id [done open]]
                                (is (= (old-status (tik! root "status" id "--edn") id) (tik/for-display l id)))
                                (is (= {:ticket id} (tik/for-write l id))))
                              (is (= ["done"] (:current (tik/for-display l done))))
                              (is (= ["opened"] (:current (tik/for-display l open))))
                              (when (tik-on-path?)
                                (testing "and what the tik subprocess on PATH shows"
                                  (doseq [id [done open]]
                                    (let [{:keys [exit out]} (sh/sh "tik" "status" id "--edn"
                                                                    :env (assoc (into {} (System/getenv)) "TIK_ROOT" root))]
                                      (is (zero? exit))
                                      (is (= (old-status out id) (tik/for-display l id)))))))))))))

(deftest a-lookup-starts-no-process
  (with-store :file (fn [{:keys [root done]}]
                      (with-redefs [sh/sh (fn [& _] (throw (ex-info "a process was started" {})))]
                        (let [l (lookup root)]
                          (is (= ["done"] (:current (tik/for-display l done))))
                          (is (some? (tik/for-write l done))))))))

(deftest an-unknown-ticket-is-nil
  (with-store :file (fn [{:keys [root done]}]
                      (let [l (lookup root)
                            unknown "00000000-0000-0000-0000-000000000000"]
                        (is (nil? (tik/for-display l unknown)))
                        (is (nil? (tik/for-write l unknown)))
                        (testing "a prefix is never resolved, though tik.api would resolve it"
                          (is (some? (api/resolve-id (api/open-store root) (subs done 0 8))) "positive control")
                          (is (nil? (tik/for-display l (subs done 0 8))))
                          (is (nil? (tik/for-write l (subs done 0 8))))
                          (is (= [] (tik/ticket-ids [(str "tik:" (subs done 0 8))]))))))))

(deftest a-definition-mismatch-shows-no-stage
  (with-store :file (fn [{:keys [root done]}]
                      (let [l (lookup root)]
                        (is (= ["done"] (:current (tik/for-display l done))) "negative control: the pinned definition")
      ;; the archived definition is gone and processes/citation.edn changed, so
      ;; the definition found no longer hashes to the pin
                        (doseq [^java.io.File f (.listFiles (io/file root "processes" "by-hash"))] (.delete f))
                        (spit (io/file root "processes" "citation.edn")
                              (pr-str (assoc definition :process/stages [{:stage/id :opened :guards []}
                                                                         {:stage/id :done :after [:opened] :guards []}
                                                                         {:stage/id :shipped :after [:done] :guards []}])))
                        (is (= :tik.api/definition-mismatch
                               (try (api/derive (api/open-store root) done) nil
                                    (catch clojure.lang.ExceptionInfo e (:type (ex-data e)))))
                            "tik.api refuses it by default")
                        (let [t (tik/for-display (lookup root) done)]
                          (is (= "a finished ticket" (:title t)))
                          (is (some #{"definition-mismatch"} (:problems t)))
                          (is (not (contains? t :current)) "the stage the changed definition would derive is not shown"))
                        (is (= {:ticket done} (tik/for-write (lookup root) done)) "the ticket still exists for a citation")))))

(deftest an-unsigned-event-shows-no-stage
  (with-store :file (fn [{:keys [root done]}]
                      (tik! root "set" done "note=unsigned" "--actor" "eve")
                      (is (:ok? (api/verify-ticket (api/open-store root) done))
                          "tik counts an unsigned event as a note, not a failure")
                      (let [t (tik/for-display (lookup root) done)]
                        (is (= ["unverified"] (:problems t)))
                        (is (not (contains? t :current)))))))

(deftest a-key-the-store-no-longer-grants-shows-no-stage
  (with-store :file (fn [{:keys [root done open]}]
                      (let [l (lookup root)]
                        (is (= ["done"] (:current (tik/for-display l done))) "negative control")
                        (let [other (tk/key-file)]
                          (spit (io/file root "actors") (str "seb " (str/trim (slurp (str other ".pub")))))
                          (testing "the changed actors file is seen at once, without waiting for the verdict to expire"
                            (let [t (tik/for-display l done)]
                              (is (= ["unverified"] (:problems t)))
                              (is (not (contains? t :current)))))
                          (is (= ["unverified"] (:problems (tik/for-display l open)))))))))

(deftest a-tampered-event-shows-no-stage
  (with-store :file (fn [{:keys [root done]}]
                      (let [events (io/file root "tickets" done "events")
                            ^java.io.File fact (first (filter #(str/includes? (slurp %) "abcdef1")
                                                              (filter #(str/ends-with? (.getName ^java.io.File %) ".edn") (.listFiles events))))]
                        (spit fact (str/replace (slurp fact) "abcdef1" "abcdef2"))
                        (is (not (:current (tik/for-display (lookup root) done))))))))

(deftest verdicts-are-reused-only-for-the-same-events
  (with-store :file (fn [{:keys [root key done]}]
                      (let [calls (atom 0)
                            now (fake/clock)
                            verify api/verify-tickets]
      ;; the original is called with its options, so its two-argument arity
      ;; does not come back through the redefined var
                        (with-redefs [api/verify-tickets (fn [store refs & [opts]] (swap! calls inc) (verify store refs (or opts {})))]
                          (let [l (lookup root {:clock now :verify-ttl 1000})]
                            (tik/for-display l done)
                            (tik/for-display l done)
                            (is (= 1 @calls) "the same events, the same trust files: verified once")
                            (apply tik! root "set" done "note=more" (signed key))
                            (is (= ["done"] (:current (tik/for-display l done))))
                            (is (= 2 @calls) "a new event is verified again")
                            (fake/advance! now 1000)
                            (tik/for-display l done)
                            (is (= 3 @calls) "the verdict expired")))))))

(deftest a-root-that-is-no-store-is-unavailable-until-it-is-one
  (with-store :file (fn [{:keys [root done]}]
                      (let [missing (str root "-later")
                            l (lookup missing)]
                        (is (= {:ticket done :problems [tik/unavailable]} (tik/for-display l done)))
                        (is (= :kajero/tik-unavailable
                               (try (tik/for-write l done) nil
                                    (catch clojure.lang.ExceptionInfo e (:reason (ex-data e))))))
                        (.renameTo (io/file root) (io/file missing))
                        (is (= ["done"] (:current (tik/for-display l done))) "the store is opened once it exists")))))

(deftest a-store-unavailable-is-never-taken-from-memory-for-a-write
  (with-store :file (fn [{:keys [root done]}]
                      (let [missing (str root "-later")
                            l (tik/cached (lookup missing) {:clock (fake/clock)})]
                        (is (= [tik/unavailable] (:problems (tik/for-display l done))))
                        (is (= :kajero/tik-unavailable
                               (try (tik/for-write l done) nil
                                    (catch clojure.lang.ExceptionInfo e (:reason (ex-data e))))))))))

(deftest a-notebook-bound-to-a-store-checks-and-shows-citations
  (doseq [backend [:file :sqlite]]
    (testing (name backend)
      (with-store backend (fn [{:keys [root done]}]
                            (let [nb (k/notebook {:dir (str (temp/temp-dir) "/notes") :tik-root root :tik-verify :sync})
                                  entry {:title "a fact" :labels {"kind" "fact"} :actor "claude"}]
                              (is (= :kajero/no-ticket
                                     (try (k/write! nb (assoc entry :evidence ["tik:00000000-0000-0000-0000-000000000000"])) nil
                                          (catch clojure.lang.ExceptionInfo e (:reason (ex-data e))))))
                              (let [{e :entry} (k/write! nb (assoc entry :evidence [(str "tik:" done)]))]
                                (is (= [{:ticket done :title "a finished ticket" :current ["done"] :process "citation"
                                         :verification :verified}]
                                       (:tickets (k/entry nb e)))))))))))

(deftest an-exception-from-tik-shows-as-a-problem-on-display
  (with-store :file (fn [{:keys [root done]}]
                      (with-redefs [api/derive (fn [& _] (throw (IllegalStateException. "a bug")))]
                        (is (= {:ticket done :problems ["tik-error"]}
                               (tik/for-display (lookup root) done)))))))

;; ------------------------------------------------------------ pending reads

(defn- eventually
  "The first value of (f) that satisfies `pred` within `ms`, or the last."
  [ms pred f]
  (let [deadline (+ (System/currentTimeMillis) ms)]
    (loop []
      (let [v (f)]
        (if (or (pred v) (> (System/currentTimeMillis) deadline))
          v
          (do (Thread/sleep 20) (recur)))))))

(defn- millis [f]
  (let [start (System/nanoTime)]
    [(f) (/ (- (System/nanoTime) start) 1e6)]))

(deftest a-slow-verification-cannot-delay-a-read
  (doseq [backend [:file :sqlite]]
    (testing (name backend)
      (with-store backend
        (fn [{:keys [root done]}]
          (let [gate (promise)
                slow (fn [store ids] (deref gate 5000 nil) (Thread/sleep 200) (api/verify-tickets store ids))
                l (tik/cached (tik/store-lookup root {:verify-batch slow}))
                _ (api/derive (api/open-store root) done)
                [t ms] (millis #(tik/for-display l done))]
            (is (< ms 2000) (str "the read took " ms " ms while verification was held"))
            (is (= :pending (:verification t)))
            (is (= "a finished ticket" (:title t)))
            (is (not (contains? t :current)) "an unverified stage is never shown")
            (let [[again ms2] (millis #(tik/for-display l done))]
              (is (< ms2 2000))
              (is (= :pending (:verification again)) "a pending answer is not remembered as final"))
            (deliver gate true)
            (let [t (eventually 30000 #(= :verified (:verification %)) #(tik/for-display l done))]
              (is (= ["done"] (:current t)))
              (is (= :verified (:verification t))))))))))

(deftest one-worker-verifies-each-pending-ticket-once
  (with-store :file
    (fn [{:keys [root done open]}]
      (let [gate (promise)
            batches (atom [])
            threads (atom #{})
            busy (atom 0)
            most (atom 0)
            slow (fn [store ids]
                   (swap! threads conj (.getName (Thread/currentThread)))
                   (swap! most max (swap! busy inc))
                   (deref gate 5000 nil)
                   (swap! batches conj (vec ids))
                   (try (api/verify-tickets store ids) (finally (swap! busy dec))))
            l (tik/store-lookup root {:verify-batch slow})
            readers (doall (for [_ (range 16)]
                             (future (dotimes [_ 5]
                                       (tik/for-display l done)
                                       (tik/for-display l open)))))]
        (run! deref readers)
        (deliver gate true)
        (is (= :verified (:verification (eventually 30000 #(= :verified (:verification %))
                                                    #(tik/for-display l done)))))
        (is (= :verified (:verification (eventually 30000 #(= :verified (:verification %))
                                                    #(tik/for-display l open)))))
        (is (= {done 1 open 1} (frequencies (mapcat identity @batches)))
            "80 reads of each ticket while it waited: verified once each")
        (is (= 1 @most) "never two batches at once")
        (is (every? #(str/starts-with? % "kajero-tik-verify-") @threads))
        (is (not-any? #(= (.getName (Thread/currentThread)) %) @threads) "never on the reader's thread")))))

(deftest prefetch-queues-a-page-of-tickets-as-one-batch
  (with-store :file
    (fn [{:keys [root done open]}]
      (let [batches (atom [])
            l (tik/store-lookup root {:verify-batch (fn [store ids]
                                                      (swap! batches conj (set ids))
                                                      (api/verify-tickets store ids))})]
        (tik/prefetch! l [done open done])
        (is (= :verified (:verification (eventually 30000 #(= :verified (:verification %))
                                                    #(tik/for-display l open)))))
        (is (= [#{done open}] @batches))
        (testing "sync verifies in the calling thread, together"
          (let [sync-batches (atom [])
                s (lookup root {:verify-batch (fn [store ids]
                                                (swap! sync-batches conj (set ids))
                                                (api/verify-tickets store ids))})]
            (tik/prefetch! s [done open])
            (is (= [#{done open}] @sync-batches))
            (is (= ["done"] (:current (tik/for-display s done))))
            (is (= 1 (count @sync-batches)) "the read found the verdict prefetch left")))))))

(deftest a-failing-verification-shows-as-failed-and-is-not-retried-for-the-same-events
  (with-store :file
    (fn [{:keys [root done]}]
      (let [calls (atom 0)
            l (lookup root {:verify-batch (fn [_ ids] (swap! calls inc)
                                            (mapv (fn [id] {:ref id :refused {:type :tik.api/too-large :message "x"}}) ids))})
            t (tik/for-display l done)]
        (is (= :failed (:verification t)))
        (is (= ["too-large"] (:problems t)))
        (is (not (contains? t :current)))
        (tik/for-display l done)
        (is (= 1 @calls))))))

(deftest a-refusal-is-remembered-only-for-the-events-it-judged
  (with-store :file
    (fn [{:keys [root key done]}]
      (let [calls (atom 0)
            l (lookup root {:verify-batch (fn [store ids]
                                            (if (= 1 (swap! calls inc))
                                              ;; the event that fixes the ticket lands while it is judged
                                              (do (apply tik! root "set" done "note=fixed" (signed key))
                                                  (mapv (fn [id] {:ref id :refused {:problem "underivable"}}) ids))
                                              (api/verify-tickets store ids)))})]
        (is (= :pending (:verification (tik/for-display l done)))
            "the refusal never judged the new event, so it is not its verdict")
        (is (= :verified (:verification (tik/for-display l done))))
        (is (= 2 @calls))))))

(deftest an-error-in-a-verification-leaves-the-worker-working
  (with-store :file
    (fn [{:keys [root done]}]
      (let [calls (atom 0)
            l (tik/store-lookup root {:verify-batch (fn [store ids]
                                                      (when (= 1 (swap! calls inc)) (throw (AssertionError. "x")))
                                                      (api/verify-tickets store ids))})]
        (is (= :pending (:verification (tik/for-display l done))))
        (is (= :verified (:verification (eventually 30000 #(= :verified (:verification %))
                                                    #(tik/for-display l done))))
            "a later read queues the ticket again and the worker verifies it")))))

(deftest a-notebook-read-returns-pending-tickets-at-once
  (with-store :file
    (fn [{:keys [root done]}]
      (let [nb (k/notebook {:dir (str (temp/temp-dir) "/notes") :tik-root root})
            {e :entry} (k/write! nb {:title "a fact" :labels {"kind" "fact"} :actor "claude"
                                     :evidence [(str "tik:" done)]})
            [t] (:tickets (k/entry nb e))]
        (is (contains? #{:pending :verified} (:verification t)))
        (when (= :pending (:verification t)) (is (not (contains? t :current))))
        (is (= ["done"] (:current (first (:tickets (eventually 30000 #(= :verified (:verification (first (:tickets %))))
                                                               #(k/entry nb e)))))))))))
