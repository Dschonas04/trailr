// Darstellung wie in Nexora: Grundton, Akzent, Seitenleiste ein- und ausklappen
// (auch mit Strg+\) und in der Breite ziehen. Steht im <head>, damit Grundton und
// Akzent vor dem ersten Bild sitzen. Gemerkt wird im Browser.
(function () {
  var d = document.documentElement;
  var GRUND = { grau: "#f7f7f6", weiss: "#ffffff", dunkel: "#1f1f1e" };
  function lies(k) { try { return localStorage.getItem("darstellung." + k); } catch (e) { return null; } }
  function merke(k, v) { try { localStorage.setItem("darstellung." + k, v); } catch (e) {} }

  function rgb(h) { return [1, 3, 5].map(function (i) { return parseInt(h.substr(i, 2), 16); }); }
  function hex(c) { return "#" + c.map(function (x) { return ("0" + Math.round(Math.max(0, Math.min(255, x))).toString(16)).slice(-2); }).join(""); }
  function hell(h) {
    return rgb(h).map(function (v) { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); })
      .reduce(function (s, v, i) { return s + v * [0.2126, 0.7152, 0.0722][i]; }, 0);
  }
  function kontrast(a, b) { var x = hell(a), y = hell(b); return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05); }
  // Der Akzent als Text auf dem Grund: so lange heller oder dunkler, bis er lesbar ist.
  function lesbar(f, g) {
    var c = rgb(f), ziel = hell(g) < 0.2 ? 255 : 0;
    for (var i = 0; i < 20 && kontrast(hex(c), g) < 4.5; i++) c = c.map(function (v) { return v + (ziel - v) * 0.12; });
    return hex(c);
  }

  function ton() {
    var t = lies("grundton") || "auto";
    if (t === "auto") t = window.matchMedia && matchMedia("(prefers-color-scheme: dark)").matches ? "dunkel" : "grau";
    return GRUND[t] ? t : "grau";
  }
  function anwenden() {
    var t = ton(), a = lies("akzent") || "#1b6ec2";
    if (!/^#[0-9a-fA-F]{6}$/.test(a)) a = "#1b6ec2";
    d.setAttribute("data-grundton", t);
    d.style.setProperty("--akzent", a);
    d.style.setProperty("--akzent-text", kontrast(a, "#ffffff") >= 3 ? "#ffffff" : "#1f1f1e");
    d.style.setProperty("--akzent-lesbar", lesbar(a, GRUND[t]));
    var b = parseInt(lies("breite"), 10);
    if (b >= 200 && b <= 420) d.style.setProperty("--leistenbreite", b + "px");
    d.classList.toggle("leiste-zu", lies("leiste") === "zu");
  }
  anwenden();
  if (window.matchMedia) matchMedia("(prefers-color-scheme: dark)").addEventListener("change", anwenden);

  var AKZENTE = [["#1b6ec2", "Blau"], ["#2ea043", "Grün"], ["#8250df", "Violett"], ["#bf5b04", "Bernstein"], ["#cf222e", "Rot"], ["#57606a", "Graphit"]];
  var TOENE = [["auto", "Wie System"], ["grau", "Grauweiß"], ["weiss", "Reinweiß"], ["dunkel", "Dunkel"]];

  function umschalten() {
    merke("leiste", d.classList.contains("leiste-zu") ? "auf" : "zu");
    anwenden();
  }

  // Alles über Delegation am Dokument: so greift es auch, wenn eine Oberfläche
  // die Leiste erst später zeichnet (React, Vue und Co.).
  function menue() { return document.getElementById("kontomenue"); }
  function schliesseMenue() {
    var m = menue(), k = document.getElementById("kontoknopf");
    if (m && !m.hidden) { m.hidden = true; if (k) k.setAttribute("aria-expanded", "false"); }
  }
  function zeichne() {
    var m = menue(); if (!m) return;
    var t = lies("grundton") || "auto", a = (lies("akzent") || "#1b6ec2").toLowerCase();
    var toene = m.querySelector("[data-toene]"), farben = m.querySelector("[data-akzente]");
    if (toene) toene.innerHTML = TOENE.map(function (x) {
      return '<button type="button" data-ton="' + x[0] + '"' + (x[0] === t ? ' class="aktiv"' : "") + ">" + x[1] + "</button>";
    }).join("");
    if (farben) farben.innerHTML = AKZENTE.map(function (x) {
      return '<button type="button" class="farbe' + (x[0] === a ? " aktiv" : "") + '" data-farbe="' + x[0] + '" title="' + x[1] + '" aria-label="' + x[1] + '" style="background:' + x[0] + '"></button>';
    }).join("");
  }

  document.addEventListener("keydown", function (e) {
    if ((e.ctrlKey || e.metaKey) && e.key === "\\") { e.preventDefault(); umschalten(); }
    if (e.key === "Escape") { schliesseMenue(); d.classList.remove("leiste-offen"); }
  });

  document.addEventListener("click", function (e) {
    var z = e.target.closest ? e.target : e.target.parentElement;
    if (!z) return;
    var leiste = document.getElementById("seitenleiste");
    if (z.closest("[data-leiste-umschalten]")) { umschalten(); return; }
    if (z.closest("#menueknopf")) { d.classList.toggle("leiste-offen"); return; }
    var wahl = z.closest("[data-ton],[data-farbe]");
    if (wahl) {
      if (wahl.dataset.ton) merke("grundton", wahl.dataset.ton);
      if (wahl.dataset.farbe) merke("akzent", wahl.dataset.farbe);
      anwenden(); zeichne(); return;
    }
    var k = z.closest("#kontoknopf");
    if (k) {
      var m = menue(); if (!m) return;
      m.hidden = !m.hidden; k.setAttribute("aria-expanded", String(!m.hidden)); zeichne(); return;
    }
    var m2 = menue();
    if (m2 && !m2.contains(z)) schliesseMenue();
    if (d.classList.contains("leiste-offen") && leiste && !leiste.contains(z)) d.classList.remove("leiste-offen");
    // Auf dem Telefon schließt ein Ziel in der Leiste sie wieder
    if (d.classList.contains("leiste-offen") && z.closest(".leistenmenue a")) d.classList.remove("leiste-offen");
  });

  // Breite ziehen, Doppelklick setzt zurück
  document.addEventListener("pointerdown", function (e) {
    var kante = e.target.closest && e.target.closest(".leiste-kante");
    if (!kante) return;
    var leiste = kante.closest(".seitenleiste");
    e.preventDefault(); kante.setPointerCapture(e.pointerId); kante.classList.add("zieht");
    var x0 = e.clientX, b0 = leiste.getBoundingClientRect().width, b = b0;
    function zug(ev) { b = Math.max(200, Math.min(420, b0 + ev.clientX - x0)); d.style.setProperty("--leistenbreite", b + "px"); }
    function los() { kante.classList.remove("zieht"); kante.removeEventListener("pointermove", zug); kante.removeEventListener("pointerup", los); merke("breite", Math.round(b)); }
    kante.addEventListener("pointermove", zug); kante.addEventListener("pointerup", los);
  });
  document.addEventListener("dblclick", function (e) {
    if (e.target.closest && e.target.closest(".leiste-kante")) { d.style.removeProperty("--leistenbreite"); merke("breite", ""); }
  });
})();
