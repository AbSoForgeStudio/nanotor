/* ============================================================
   NanoTor Lab - Frontend Logic (Django edition)
   ============================================================ */

(function () {
  "use strict";

  const $ = (sel, ctx) => (ctx || document).querySelector(sel);
  const $$ = (sel, ctx) => Array.from((ctx || document).querySelectorAll(sel));

  const LS_PROGRESS = "cs_progress";
  const LS_CTF = "cs_ctf_solved";

  /* ---------- helpers ---------- */
  function esc(s) {
    return String(s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function csrfToken() {
    const meta = $('meta[name="csrf-token"]');
    return meta ? meta.content : "";
  }

  function readJSON(key, fallback) {
    try {
      return JSON.parse(localStorage.getItem(key)) || fallback;
    } catch (e) {
      return fallback;
    }
  }
  function writeJSON(key, value) {
    localStorage.setItem(key, JSON.stringify(value));
  }

  function readScriptJSON(id, fallback) {
    const el = document.getElementById(id);
    if (!el) return fallback;
    try {
      return JSON.parse(el.textContent);
    } catch (e) {
      return fallback;
    }
  }

  function copyText(text, btn) {
    const done = () => {
      if (!btn) return;
      const old = btn.textContent;
      btn.textContent = "✓ Copied";
      setTimeout(() => (btn.textContent = old), 1400);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done).catch(() => fallbackCopy(text, done));
    } else {
      fallbackCopy(text, done);
    }
  }
  function fallbackCopy(text, done) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand("copy");
    } catch (e) {}
    document.body.removeChild(ta);
    done();
  }

  /* ---------- sidebar ---------- */
  function initSidebar() {
    const btn = $(".menu-btn");
    const sidebar = $(".sidebar");
    const backdrop = $("#sidebar-backdrop");
    if (!btn || !sidebar) return;
    const setOpen = (open) => {
      sidebar.classList.toggle("open", open);
      document.body.classList.toggle("no-scroll", open);
      if (backdrop) backdrop.classList.toggle("show", open);
    };
    btn.addEventListener("click", () => setOpen(!sidebar.classList.contains("open")));
    if (backdrop) backdrop.addEventListener("click", () => setOpen(false));
    document.addEventListener("click", (e) => {
      if (
        sidebar.classList.contains("open") &&
        !sidebar.contains(e.target) &&
        !btn.contains(e.target)
      ) {
        setOpen(false);
      }
    });
  }

  /* ---------- animated counters ---------- */
  function initCounters() {
    $$("[data-count]").forEach((el) => {
      const target = parseInt(el.dataset.count, 10) || 0;
      const dur = 900;
      const start = performance.now();
      function tick(now) {
        const p = Math.min((now - start) / dur, 1);
        const eased = 1 - Math.pow(1 - p, 3);
        el.textContent = Math.round(target * eased).toLocaleString("en-US");
        if (p < 1) requestAnimationFrame(tick);
      }
      requestAnimationFrame(tick);
    });
  }

  /* ---------- global search (tools page) ---------- */
  function initSearch() {
    const input = $("#global-search");
    if (!input) return;

    input.addEventListener("input", () => {
      const q = input.value.trim().toLowerCase();
      $$(".tool-card").forEach((card) => {
        const hay = (card.dataset.search || "").toLowerCase();
        card.style.display = hay.includes(q) ? "" : "none";
      });
      const visible = $$(".tool-card").filter((c) => c.style.display !== "none").length;
      const empty = $("#search-empty");
      if (empty) empty.style.display = visible ? "none" : "block";
    });

    /* category chips */
    $$(".chip[data-filter]").forEach((chip) => {
      chip.addEventListener("click", () => {
        $$(".chip[data-filter]").forEach((c) => c.classList.remove("active"));
        chip.classList.add("active");
        const f = chip.dataset.filter;
        $$(".category-section").forEach((sec) => {
          const show = f === "all" || sec.dataset.category === f;
          sec.style.display = show ? "" : "none";
        });
      });
    });
  }

  /* ============================================================
     TOOL PAGE: file-drop UI + copy buttons + map rendering
     ============================================================ */
  function initFileDrop() {
    $$("[data-file-drop]").forEach((drop) => {
      const input = drop.querySelector('input[type="file"]');
      if (!input) return;
      const nameEl = drop.querySelector(".file-name");
      drop.addEventListener("click", () => input.click());
      input.addEventListener("change", () => {
        if (input.files[0]) nameEl.textContent = "📎 " + input.files[0].name;
      });
      ["dragover", "dragenter"].forEach((ev) =>
        drop.addEventListener(ev, (e) => {
          e.preventDefault();
          drop.classList.add("drag");
        })
      );
      ["dragleave", "drop"].forEach((ev) =>
        drop.addEventListener(ev, (e) => {
          e.preventDefault();
          drop.classList.remove("drag");
        })
      );
      drop.addEventListener("drop", (e) => {
        if (e.dataTransfer.files[0]) {
          input.files = e.dataTransfer.files;
          nameEl.textContent = "📎 " + input.files[0].name;
        }
      });
    });
  }

  function initCopyButtons() {
    document.addEventListener("click", (e) => {
      const btn = e.target.closest("[data-copy]");
      if (!btn) return;
      const raw = btn.previousElementSibling;
      const text = raw ? raw.dataset.rawText || raw.textContent : "";
      copyText(text.trim(), btn);
    });
  }

  /* ---------- Leaflet map rendering ---------- */
  let leafletPromise = null;
  function loadLeaflet() {
    if (window.L) return Promise.resolve();
    if (leafletPromise) return leafletPromise;
    leafletPromise = new Promise((resolve, reject) => {
      const css = document.createElement("link");
      css.rel = "stylesheet";
      css.href = "https://unpkg.com/leaflet@1.9.4/dist/leaflet.css";
      document.head.appendChild(css);
      const js = document.createElement("script");
      js.src = "https://unpkg.com/leaflet@1.9.4/dist/leaflet.js";
      js.onload = () => resolve();
      js.onerror = () => reject(new Error("Map library could not load (internet required)."));
      document.head.appendChild(js);
    });
    return leafletPromise;
  }

  function initLiveMaps() {
    const containers = $$(".live-map");
    if (!containers.length) return;
    loadLeaflet()
      .then(() => {
        containers.forEach((container) => {
          const lat = parseFloat(container.dataset.lat);
          const lon = parseFloat(container.dataset.lon);
          const label = container.dataset.label || "Target";
          const zoom = parseInt(container.dataset.zoom, 10) || 8;
          const map = L.map(container, {
            center: [lat, lon],
            zoom: zoom,
            scrollWheelZoom: false,
          });
          L.tileLayer("https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png", {
            attribution:
              '&copy; <a href="https://www.openstreetmap.org/copyright">OSM</a> &copy; <a href="https://carto.com/attributions">CARTO</a>',
            maxZoom: 19,
          }).addTo(map);
          L.marker([lat, lon], {
            icon: L.divIcon({
              className: "live-marker",
              html: "📍",
              iconSize: [26, 26],
              iconAnchor: [13, 26],
            }),
          })
            .addTo(map)
            .bindPopup("<b>" + esc(label) + "</b><br>Lat: " + lat + "<br>Lon: " + lon)
            .openPopup();
          setTimeout(() => map.invalidateSize(), 150);
        });
      })
      .catch(() => {
        containers.forEach((container) => {
          container.innerHTML =
            '<div class="t-msg warn">⚠ Map library could not load (internet required). ' +
            "Coordinates: " + container.dataset.lat + ", " + container.dataset.lon + "</div>";
        });
      });
  }

  /* ============================================================
     LESSON QUIZ + progress
     ============================================================ */
  function initQuiz() {
    const host = $("#quiz-app");
    if (!host) return;
    const lessonId = host.dataset.lesson;
    const questions = readScriptJSON("lesson-quiz", []);
    const progress = readJSON(LS_PROGRESS, {});
    const done = progress[lessonId];

    if (done) {
      host.innerHTML =
        '<div class="t-msg ok">✅ Lesson complete! Great work. Move to the next lesson.</div>';
      return;
    }
    if (!questions.length) return;

    host.innerHTML = questions
      .map(
        (q, qi) =>
          '<div class="card quiz-card" data-q="' +
          qi +
          '"><div class="q">' +
          esc(q.q) +
          "</div>" +
          q.options
            .map((o, oi) => '<button class="quiz-option" data-oi="' + oi + '">' + esc(o) + "</button>")
            .join("") +
          '<div class="quiz-result"></div></div>'
      )
      .join("");

    let correctCount = 0;
    let answered = 0;

    $$(".quiz-card", host).forEach((card) => {
      const qi = parseInt(card.dataset.q, 10);
      const q = questions[qi];
      $$(".quiz-option", card).forEach((btn) => {
        btn.addEventListener("click", () => {
          if (card.dataset.done) return;
          card.dataset.done = "1";
          const chosen = parseInt(btn.dataset.oi, 10);
          answered++;
          if (chosen === q.answer) {
            correctCount++;
            btn.classList.add("correct");
            card.querySelector(".quiz-result").className = "quiz-result pass";
            card.querySelector(".quiz-result").textContent = "✅ Correct!";
          } else {
            btn.classList.add("wrong");
            $$(".quiz-option", card).forEach((b) => {
              if (parseInt(b.dataset.oi, 10) === q.answer) b.classList.add("correct");
            });
            card.querySelector(".quiz-result").className = "quiz-result fail";
            card.querySelector(".quiz-result").textContent =
              "❌ Not quite. Correct answer highlighted above.";
          }
          $$(".quiz-option", card).forEach((b) => b.classList.add("disabled"));

          if (answered === questions.length) {
            const score = Math.round((correctCount / questions.length) * 100);
            const pass = score >= 60;
            const box = document.createElement("div");
            box.className = "t-msg " + (pass ? "ok" : "warn");
            box.innerHTML =
              (pass ? "🎉 Lesson passed! Score: " : "Score: ") +
              score +
              "%" +
              (pass
                ? ""
                : " - Review the content above and retry to unlock the next lesson.");
            host.appendChild(box);
            if (pass) {
              progress[lessonId] = { score: score, date: new Date().toISOString() };
              writeJSON(LS_PROGRESS, progress);
              const bar = $(".progress-fill[data-lesson='" + lessonId + "']");
              if (bar) bar.style.width = "100%";
            }
          }
        });
      });
    });
  }

  function initLearnProgress() {
    $$(".progress-fill").forEach((bar) => {
      const progress = readJSON(LS_PROGRESS, {});
      if (bar.dataset.lessons) {
        const done = bar.dataset.lessons
          .split(",")
          .filter((id) => id && progress[id]);
        if (done.length === bar.dataset.lessons.split(",").filter((id) => id).length)
          bar.style.width = "100%";
        else if (done.length) bar.style.width = "40%";
      } else if (progress[bar.dataset.lesson]) {
        bar.style.width = "100%";
      }
    });
  }

  /* ============================================================
     CTF
     ============================================================ */
  function initCTF() {
    const host = $("#ctf-app");
    if (!host) return;
    const challenges = readScriptJSON("ctf-challenges", []);
    const solved = readJSON(LS_CTF, []);
    const overlay = $("#ctf-modal");
    let current = null;

    const scoreEl = $("#ctf-score");
    const renderScore = () => {
      const points = challenges.reduce(
        (sum, c) => sum + (solved.includes(c.id) ? c.points : 0),
        0
      );
      const total = challenges.reduce((s, c) => s + c.points, 0);
      if (scoreEl) scoreEl.innerHTML = "🏆 Score: <b>" + points + "</b> / " + total + " pts";
    };

    renderScore();

    $$(".ctf-card", host).forEach((card) => {
      const id = card.dataset.id;
      if (solved.includes(id)) {
        card.classList.add("solved");
        card.querySelector(".ctf-status").textContent = "✅ SOLVED";
      }
      card.addEventListener("click", () => {
        current = challenges.find((c) => c.id === id);
        openModal(current, solved.includes(id));
      });
    });

    function openModal(c, alreadySolved) {
      if (!c) return;
      const title = $("#ctf-modal-title");
      const meta = $("#ctf-modal-meta");
      const body = $("#ctf-modal-body");
      title.textContent = c.title;
      meta.innerHTML =
        '<span class="badge ' + esc(c.difficulty) + '">' + esc(c.difficulty) + "</span> " +
        '<span class="badge cat">' + esc(c.category) + "</span> " +
        '<span class="badge cat">' + c.points + " pts</span>";
      body.innerHTML =
        '<p class="modal-desc">' + esc(c.description) + "</p>" +
        '<div class="flag-box">' + esc(c.data) + "</div>" +
        '<div class="flag-hint">💡 Hint: ' + esc(c.hint) + "</div>" +
        '<input class="flag-input" placeholder="flag{...}" autocomplete="off">' +
        '<button class="btn btn-primary btn-block" id="flag-submit">Submit Flag</button>' +
        '<div class="modal-result"></div>';

      if (alreadySolved) {
        body.querySelector("#flag-submit").textContent = "✅ Already Solved";
        body.querySelector("#flag-submit").disabled = true;
      }

      const submitBtn = body.querySelector("#flag-submit");
      const input = body.querySelector(".flag-input");
      submitBtn.addEventListener("click", () => submitFlag(input.value));
      input.addEventListener("keydown", (e) => {
        if (e.key === "Enter") submitFlag(input.value);
      });

      overlay.classList.add("open");
    }

    async function submitFlag(flag) {
      const submitBtn = $("#flag-submit");
      const resultEl = $(".modal-result");
      if (!submitBtn || !current) return;
      submitBtn.disabled = true;
      try {
        const resp = await fetch("/api/ctf/verify", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRFToken": csrfToken(),
          },
          body: JSON.stringify({ challenge_id: current.id, flag: flag }),
        });
        const data = await resp.json();
        if (data.correct) {
          resultEl.className = "modal-result good";
          resultEl.textContent = "🎉 Correct! +" + current.points + " points. Flag captured!";
          if (!solved.includes(current.id)) {
            solved.push(current.id);
            writeJSON(LS_CTF, solved);
            renderScore();
            const card = $('.ctf-card[data-id="' + current.id + '"]');
            if (card) {
              card.classList.add("solved");
              card.querySelector(".ctf-status").textContent = "✅ SOLVED";
            }
          }
          submitBtn.textContent = "✅ Solved!";
          submitBtn.disabled = true;
        } else {
          resultEl.className = "modal-result bad";
          resultEl.textContent = "❌ Wrong flag. Try again - the hint is your friend!";
        }
      } catch (e) {
        resultEl.className = "modal-result bad";
        resultEl.textContent = "Network error: " + e.message;
      } finally {
        submitBtn.disabled = false;
      }
    }

    $(".modal-close") &&
      $(".modal-close").addEventListener("click", () => overlay.classList.remove("open"));
    overlay.addEventListener("click", (e) => {
      if (e.target === overlay) overlay.classList.remove("open");
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") overlay.classList.remove("open");
    });
  }

  /* ============================================================
     Glossary
     ============================================================ */
  function initGlossary() {
    const input = $("#glossary-search");
    const list = $("#glossary-list");
    if (!input || !list) return;

    input.addEventListener("input", () => {
      const q = input.value.trim().toLowerCase();
      let shown = 0;
      $$(".term-item", list).forEach((item) => {
        const hay = (item.dataset.search || "").toLowerCase();
        const show = hay.includes(q);
        item.style.display = show ? "" : "none";
        if (show) shown++;
      });
      const empty = $("#glossary-empty");
      if (empty) empty.style.display = shown ? "none" : "block";
    });
  }

  /* ============================================================
     Boot
     ============================================================ */
  document.addEventListener("DOMContentLoaded", () => {
    initSidebar();
    initCounters();
    initSearch();
    initFileDrop();
    initCopyButtons();
    initLiveMaps();
    initQuiz();
    initLearnProgress();
    initCTF();
    initGlossary();

    /* year in footers */
    $$("[data-year]").forEach((el) => (el.textContent = new Date().getFullYear()));
  });
})();
