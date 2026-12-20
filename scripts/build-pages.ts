// Builds the static GitHub Pages project page (docs/index.html) from the app's i18n dictionaries.
// Run with: bun run scripts/build-pages.ts
import fs from "node:fs";
import path from "node:path";
import { LOCALES, LOCALE_NAMES, getDict, type Locale } from "../src/i18n";

const REPO_URL = "https://github.com/ErdalBirinci/CyberForWhat";

// Text that exists only on the static project page (all other text comes from src/i18n).
const PAGES: Record<Locale, Record<string, string>> = {
  en: {
    "pages.eyebrow": "Public project — static overview",
    "pages.note": "This is the static project page on GitHub Pages. The full CyberForWhat application (Next.js server, SQLite database and scan workers) runs locally with Bun. See Quick start below.",
    "pages.repo_cta": "View source on GitHub",
    "pages.quick_title": "Quick start",
    "pages.quick_note": "Run these commands in the project root. The app starts on http://127.0.0.1:3000.",
    "pages.stack_title": "Tech stack",
    "pages.issues": "Report an issue",
    "pages.top": "Back to top",
    "pages.nav_safety": "Safety",
    "pages.nav_quickstart": "Quick start",
    "pages.aria_main": "Main",
    "pages.aria_lang": "Language",
    "pages.code_note1": "plans, default settings, fictional demo organization",
    "pages.code_note3": "automated tests",
    "pages.code_note4": "production build",
    "pages.stack_s4": "Reports in 5 formats (JSON, CSV, PDF, DOCX, XLSX) and 7 languages",
    "pages.stack_tests": "Tests",
    "cap.4.title": "Network Exposure Assessment",
    "cap.7.title": "Vulnerability Disclosure Assessment",
    "cap.10.title": "Remediation Management",
  },
  fi: {
    "pages.eyebrow": "Julkinen projekti — staattinen yleiskatsaus",
    "pages.note": "Tämä on GitHub Pagesissa oleva staattinen projektisivu. Koko CyberForWhat-sovellus (Next.js-palvelin, SQLite-tietokanta ja skannaustyöntekijät) ajetaan paikallisesti Bunilla. Katso pika-aloitus alta.",
    "pages.repo_cta": "Katso lähdekoodi GitHubissa",
    "pages.quick_title": "Pika-aloitus",
    "pages.quick_note": "Aja nämä komennot projektin juurikansiossa. Sovellus käynnistyy osoitteessa http://127.0.0.1:3000.",
    "pages.stack_title": "Teknologiapino",
    "pages.issues": "Ilmoita ongelmasta",
    "pages.top": "Takaisin alkuun",
    "pages.nav_safety": "Turvallisuus",
    "pages.nav_quickstart": "Pika-aloitus",
    "pages.aria_main": "Päävalikko",
    "pages.aria_lang": "Kieli",
    "pages.code_note1": "suunnitelmat, oletusasetukset, kuvitteellinen demo-organisaatio",
    "pages.code_note3": "automaattiset testit",
    "pages.code_note4": "tuotantoversio",
    "pages.stack_s4": "Raportit viidessä muodossa (JSON, CSV, PDF, DOCX, XLSX) ja seitsemällä kielellä",
    "pages.stack_tests": "Testit",
  },
  sv: {
    "pages.eyebrow": "Offentligt projekt — statisk översikt",
    "pages.note": "Detta är den statiska projektsidan på GitHub Pages. Hela CyberForWhat-applikationen (Next.js-server, SQLite-databas och skanningsarbetare) körs lokalt med Bun. Se snabbstarten nedan.",
    "pages.repo_cta": "Visa källkoden på GitHub",
    "pages.quick_title": "Snabbstart",
    "pages.quick_note": "Kör dessa kommandon i projektets rotmapp. Applikationen startar på http://127.0.0.1:3000.",
    "pages.stack_title": "Teknikstack",
    "pages.issues": "Rapportera ett problem",
    "pages.top": "Tillbaka till toppen",
    "pages.nav_safety": "Säkerhet",
    "pages.nav_quickstart": "Snabbstart",
    "pages.aria_main": "Huvudmeny",
    "pages.aria_lang": "Språk",
    "pages.code_note1": "planer, standardinställningar, fiktiv demo-organisation",
    "pages.code_note3": "automatiska tester",
    "pages.code_note4": "produktionsbygge",
    "pages.stack_s4": "Rapporter i 5 format (JSON, CSV, PDF, DOCX, XLSX) och 7 språk",
    "pages.stack_tests": "Tester",
    "cap.4.title": "Bedömning av nätverks\u00ADexponering",
    "cap.7.title": "Bedömning av sårbarhets\u00ADrapportering",
  },
  de: {
    "pages.eyebrow": "Öffentliches Projekt — statische Übersicht",
    "pages.note": "Dies ist die statische Projektseite auf GitHub Pages. Die vollständige CyberForWhat-Anwendung (Next.js-Server, SQLite-Datenbank und Scan-Worker) läuft lokal mit Bun. Siehe Schnellstart unten.",
    "pages.repo_cta": "Quellcode auf GitHub ansehen",
    "pages.quick_title": "Schnellstart",
    "pages.quick_note": "Führen Sie diese Befehle im Projektstammverzeichnis aus. Die Anwendung startet auf http://127.0.0.1:3000.",
    "pages.stack_title": "Technologie-Stack",
    "pages.issues": "Problem melden",
    "pages.top": "Nach oben",
    "pages.nav_safety": "Sicherheit",
    "pages.nav_quickstart": "Schnellstart",
    "pages.aria_main": "Hauptnavigation",
    "pages.aria_lang": "Sprache",
    "pages.code_note1": "Tarife, Standardeinstellungen, fiktive Demo-Organisation",
    "pages.code_note3": "automatisierte Tests",
    "pages.code_note4": "Produktions-Build",
    "pages.stack_s4": "Berichte in 5 Formaten (JSON, CSV, PDF, DOCX, XLSX) und 7 Sprachen",
    "pages.stack_tests": "Tests",
    "cap.4.title": "Bewertung der Netzwerk\u00ADexposition",
    "cap.10.title": "Behebungs\u00ADmanagement",
  },
  fr: {
    "pages.eyebrow": "Projet public — aperçu statique",
    "pages.note": "Ceci est la page de projet statique sur GitHub Pages. L'application CyberForWhat complète (serveur Next.js, base SQLite et workers de scan) s'exécute localement avec Bun. Voir le démarrage rapide ci-dessous.",
    "pages.repo_cta": "Voir le code source sur GitHub",
    "pages.quick_title": "Démarrage rapide",
    "pages.quick_note": "Exécutez ces commandes à la racine du projet. L'application démarre sur http://127.0.0.1:3000.",
    "pages.stack_title": "Pile technologique",
    "pages.issues": "Signaler un problème",
    "pages.top": "Retour en haut",
    "pages.nav_safety": "Sécurité",
    "pages.nav_quickstart": "Démarrage rapide",
    "pages.aria_main": "Navigation principale",
    "pages.aria_lang": "Langue",
    "pages.code_note1": "offres, paramètres par défaut, organisation de démonstration fictive",
    "pages.code_note3": "tests automatisés",
    "pages.code_note4": "build de production",
    "pages.stack_s4": "Rapports en 5 formats (JSON, CSV, PDF, DOCX, XLSX) et 7 langues",
    "pages.stack_tests": "Tests",
  },
  es: {
    "pages.eyebrow": "Proyecto público — resumen estático",
    "pages.note": "Esta es la página de proyecto estática en GitHub Pages. La aplicación completa de CyberForWhat (servidor Next.js, base de datos SQLite y workers de escaneo) se ejecuta localmente con Bun. Consulta el inicio rápido a continuación.",
    "pages.repo_cta": "Ver el código fuente en GitHub",
    "pages.quick_title": "Inicio rápido",
    "pages.quick_note": "Ejecuta estos comandos en la raíz del proyecto. La aplicación se inicia en http://127.0.0.1:3000.",
    "pages.stack_title": "Tecnologías",
    "pages.issues": "Informar de un problema",
    "pages.top": "Volver arriba",
    "pages.nav_safety": "Seguridad",
    "pages.nav_quickstart": "Inicio rápido",
    "pages.aria_main": "Navegación principal",
    "pages.aria_lang": "Idioma",
    "pages.code_note1": "planes, configuración predeterminada, organización de demostración ficticia",
    "pages.code_note3": "pruebas automatizadas",
    "pages.code_note4": "compilación de producción",
    "pages.stack_s4": "Informes en 5 formatos (JSON, CSV, PDF, DOCX, XLSX) y 7 idiomas",
    "pages.stack_tests": "Pruebas",
  },
  tr: {
    "pages.eyebrow": "Herkese açık proje — statik genel bakış",
    "pages.note": "Bu, GitHub Pages'teki statik proje sayfasıdır. CyberForWhat uygulamasının tamamı (Next.js sunucusu, SQLite veritabanı ve tarama işçileri) Bun ile yerel olarak çalışır. Aşağıdaki hızlı başlangıca bakın.",
    "pages.repo_cta": "Kaynak kodunu GitHub'da görüntüle",
    "pages.quick_title": "Hızlı başlangıç",
    "pages.quick_note": "Bu komutları proje kök klasöründe çalıştırın. Uygulama http://127.0.0.1:3000 adresinde başlar.",
    "pages.stack_title": "Teknoloji yığını",
    "pages.issues": "Sorun bildir",
    "pages.top": "Başa dön",
    "pages.nav_safety": "Güvenlik",
    "pages.nav_quickstart": "Hızlı başlangıç",
    "pages.aria_main": "Ana menü",
    "pages.aria_lang": "Dil",
    "pages.code_note1": "planlar, varsayılan ayarlar, kurgusal demo kuruluş",
    "pages.code_note3": "otomatik testler",
    "pages.code_note4": "üretim derlemesi",
    "pages.stack_s4": "5 formatta (JSON, CSV, PDF, DOCX, XLSX) ve 7 dilde raporlar",
    "pages.stack_tests": "Testler",
  },
};

// Translation keys used by the static page.
const KEYS: string[] = [
  "brand.tagline", "common.language", "common.severity", "common.asset", "common.status", "common.risk_score",
  "nav.platform", "nav.capabilities", "nav.how_it_works", "nav.resources", "res.documentation",
  "hero.badge", "hero.title_1", "hero.title_2", "hero.subtitle", "hero.pill_1", "hero.pill_2", "hero.pill_3",
  "hero.stat_1", "hero.stat_2", "hero.stat_3",
  "prev.badge", "prev.title", "prev.subtitle", "prev.score", "prev.assets", "prev.services", "prev.critical",
  "prev.demo_note", "app.nav.findings", "dash.grade", "dash.coverage",
  "sev.critical", "sev.high", "sev.medium", "sev.low",
  "fstatus.open", "fstatus.in_progress",
  "cat.secret_exposure", "cat.network_exposure", "cat.certificate_expiration", "cat.http_security", "cat.email_authentication",
  "cap.title", "cap.subtitle", "how.title", "how.subtitle",
  "scanpolicy.title", "scanpolicy.subtitle", "method.title", "method.subtitle", "method.point_1", "method.point_2",
  "method.point_3", "method.point_4", "method.p1", "method.p2", "method.p3", "method.p4",
  "assess.title", "assess.subtitle",
  "footer.copy",
];
for (let i = 1; i <= 10; i++) KEYS.push(`cap.${i}.title`, `cap.${i}.desc`);
for (let i = 1; i <= 6; i++) KEYS.push(`how.${i}.title`, `how.${i}.desc`, `scanpolicy.${i}`);
for (let i = 1; i <= 13; i++) KEYS.push(`assess.${i}`);
const CUSTOM_KEYS = Object.keys(PAGES.en);
const ALL_KEYS = [...KEYS, ...CUSTOM_KEYS];

const dicts: Record<string, Record<string, string>> = {};
for (const l of LOCALES) {
  const base = getDict(l);
  const out: Record<string, string> = {};
  for (const k of ALL_KEYS) {
    const v = PAGES[l]?.[k] ?? base[k];
    if (v !== undefined) out[k] = v;
  }
  dicts[l] = out;
}

const en = dicts.en;
const t = (k: string): string => en[k] ?? k;
const esc = (s: unknown): string =>
  String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

const I = 'class="ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"';
const ICON_CHECK = `<svg ${I}><path d="M20 6 9 17l-5-5"/></svg>`;
const ICON_ARROW = `<svg ${I}><path d="M5 12h14M13 6l6 6-6 6"/></svg>`;
const ICON_SHIELD = `<svg ${I}><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>`;
const ICON_ALERT = `<svg ${I}><path d="M12 9v4m0 4h.01M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/></svg>`;
const ICON_GITHUB = `<svg class="ic" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true"><path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27s1.36.09 2 .27c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8z"/></svg>`;

const css = `
:root{color-scheme:dark;--bg:#04080f;--text:#e6edf7;--muted:#8fa3bf;--dim:#61768f;--cyan:#22d3ee;--cyan2:#67e8f9;--violet:#8b5cf6;--border:rgba(103,140,196,.18);--border2:rgba(103,140,196,.32);--mono:"Cascadia Code","JetBrains Mono",ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;--sans:"Segoe UI","Inter",ui-sans-serif,system-ui,-apple-system,"Helvetica Neue",Arial,sans-serif}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--text);font-family:var(--sans);line-height:1.55;-webkit-font-smoothing:antialiased;overflow-x:hidden}
::selection{background:rgba(34,211,238,.28);color:#fff}
a{color:inherit;text-decoration:none}
h1,h2,h3,p,ul,ol{margin:0}
ul,ol{padding:0;list-style:none}
.ic{width:16px;height:16px;flex:none}
.cfw-bg{position:fixed;inset:0;z-index:-2;pointer-events:none;background:radial-gradient(1100px 620px at 78% -8%,rgba(34,211,238,.13),transparent 60%),radial-gradient(900px 600px at 8% 8%,rgba(139,92,246,.11),transparent 62%),radial-gradient(1200px 800px at 50% 110%,rgba(14,116,144,.12),transparent 65%),linear-gradient(180deg,#04080f 0%,#060c17 40%,#04080f 100%)}
.cfw-grid{position:fixed;inset:0;z-index:-1;pointer-events:none;opacity:.5;background-image:linear-gradient(rgba(120,150,200,.05) 1px,transparent 1px),linear-gradient(90deg,rgba(120,150,200,.05) 1px,transparent 1px);background-size:56px 56px;-webkit-mask-image:radial-gradient(ellipse 90% 70% at 50% 20%,#000 30%,transparent 78%);mask-image:radial-gradient(ellipse 90% 70% at 50% 20%,#000 30%,transparent 78%)}
.wrap{max-width:1200px;margin:0 auto;padding:0 24px}
.panel{background:linear-gradient(180deg,rgba(16,29,52,.78) 0%,rgba(8,17,32,.78) 100%);border:1px solid var(--border);border-radius:18px;box-shadow:inset 0 1px 0 rgba(255,255,255,.04),0 20px 50px -30px rgba(0,0,0,.8);backdrop-filter:blur(14px)}
.panel-soft{background:rgba(13,25,45,.55);border:1px solid rgba(103,140,196,.13);border-radius:14px}
.eyebrow{display:inline-flex;align-items:center;gap:8px;font-size:11px;letter-spacing:.18em;text-transform:uppercase;font-weight:600;color:var(--cyan2)}
.eyebrow::before{content:"";width:18px;height:1px;background:var(--cyan);opacity:.8}
h1{font-size:clamp(2.3rem,4.6vw,4rem);line-height:1.04;font-weight:700;letter-spacing:-.035em;color:#f5f9ff}
h2{font-size:clamp(1.6rem,2.8vw,2.3rem);line-height:1.13;font-weight:700;letter-spacing:-.025em;color:#f2f7fd}
h3{font-size:1.05rem;font-weight:650;letter-spacing:-.01em;color:#eef4fb}
.grad{background:linear-gradient(92deg,#67e8f9 0%,#22d3ee 35%,#a78bfa 100%);-webkit-background-clip:text;background-clip:text;color:transparent}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;padding:10px 18px;border-radius:11px;font-size:.9rem;font-weight:600;border:1px solid var(--border2);color:#e8f0fa;background:rgba(18,32,56,.6);transition:transform .15s ease,border-color .15s ease,background .15s ease;white-space:nowrap}
.btn:hover{border-color:rgba(103,232,249,.55);background:rgba(23,41,70,.85)}
.btn:active{transform:translateY(1px)}
.btn-primary{background:linear-gradient(180deg,#67e8f9 0%,#22d3ee 55%,#0ea5c6 100%);color:#03121a;border-color:rgba(103,232,249,.7);box-shadow:0 10px 30px -12px rgba(34,211,238,.65),inset 0 1px 0 rgba(255,255,255,.45)}
.btn-primary:hover{background:linear-gradient(180deg,#8bf0ff 0%,#3ad9f1 55%,#12b4d6 100%);border-color:#a5f3fc}
.btn-sm{padding:6px 12px;font-size:.8rem;border-radius:9px}
.btn-lg{padding:13px 22px;font-size:.96rem;border-radius:13px}
.chip{display:inline-flex;align-items:center;gap:6px;padding:4px 10px;border-radius:999px;font-size:.72rem;font-weight:600;letter-spacing:.02em;border:1px solid var(--border);background:rgba(15,28,50,.65);color:var(--muted);white-space:nowrap}
.chip-warn{border-color:rgba(251,191,36,.4);background:rgba(251,191,36,.1);color:#fde68a}
.badge{display:inline-flex;align-items:center;padding:2px 9px;border-radius:999px;font-size:.68rem;font-weight:700;letter-spacing:.04em;text-transform:uppercase;border:1px solid transparent;white-space:nowrap}
.sev-critical{background:rgba(244,63,94,.14);color:#fda4af;border-color:rgba(244,63,94,.42)}
.sev-high{background:rgba(251,146,60,.13);color:#fdba74;border-color:rgba(251,146,60,.4)}
.sev-medium{background:rgba(251,191,36,.12);color:#fcd34d;border-color:rgba(251,191,36,.36)}
.sev-low{background:rgba(96,165,250,.12);color:#93c5fd;border-color:rgba(96,165,250,.36)}
header{position:sticky;top:0;z-index:50;backdrop-filter:blur(18px);background:rgba(4,8,15,.78);border-bottom:1px solid rgba(103,140,196,.12)}
.nav{display:flex;height:66px;align-items:center;justify-content:space-between;gap:16px}
.brand{display:flex;align-items:center;gap:10px;font-weight:700;font-size:1.02rem;letter-spacing:-.01em;color:#fff}
.brand-mark{display:flex;width:34px;height:34px;align-items:center;justify-content:center;border-radius:11px;border:1px solid rgba(34,211,238,.4);background:linear-gradient(135deg,rgba(34,211,238,.25),rgba(139,92,246,.2));color:var(--cyan2)}
.brand b{color:var(--cyan2);font-weight:700}
.nav-links{display:flex;align-items:center;gap:2px}
.nav-links a{padding:8px 12px;border-radius:9px;font-size:.86rem;font-weight:500;color:#cbd5e1}
.nav-links a:hover{background:rgba(255,255,255,.05);color:#fff}
.nav-actions{display:flex;align-items:center;gap:8px}
select.lang{background:rgba(6,13,26,.75);border:1px solid var(--border2);border-radius:9px;color:#dbe7f5;font-size:.78rem;padding:7px 8px;outline:none}
select.lang:focus{border-color:rgba(34,211,238,.6)}
@media (max-width:1040px){.nav-links{display:none}}
@media (max-width:560px){.nav-actions .gh-text{display:none}}
.hero{padding:72px 0 44px}
.hero-grid{display:grid;grid-template-columns:1.08fr 1fr;gap:44px;align-items:center}
.hero h1{margin-top:20px}
.hero .sub{margin-top:22px;max-width:560px;font-size:1.04rem;color:rgba(226,232,240,.9)}
.hero-cta{display:flex;flex-wrap:wrap;gap:12px;margin-top:28px}
.pills{display:grid;gap:10px;margin-top:30px}
.pills li{display:flex;align-items:center;gap:12px;font-size:.86rem;color:#e2e8f0}
.pill-ic{display:flex;width:28px;height:28px;align-items:center;justify-content:center;border-radius:9px;border:1px solid rgba(34,211,238,.25);background:rgba(34,211,238,.1);color:var(--cyan2)}
.stats{display:flex;flex-wrap:wrap;gap:6px 22px;margin-top:26px;font-family:var(--mono);font-size:11px;color:var(--dim)}
.score-card{padding:22px;display:grid;gap:14px}
.score-head{display:flex;align-items:center;justify-content:space-between;gap:10px}
.score-top{display:grid;grid-template-columns:1fr 1fr 1fr;gap:10px}
.kpi{padding:12px 14px}
.kpi .k{font-size:11px;color:var(--muted)}
.kpi .v{margin-top:4px;font-size:1.35rem;font-weight:700;letter-spacing:-.02em}
.ring-row{display:flex;align-items:center;gap:20px;padding:18px}
.ring{position:relative;width:138px;height:138px;flex:none}
.ring svg{position:absolute;inset:0;transform:rotate(-90deg)}
.ring-in{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center}
.ring-in .num{font-size:2rem;font-weight:700;letter-spacing:-.03em;color:#fff;line-height:1.1}
.ring-in .cap{font-size:11px;color:var(--muted)}
.ring-side .t{font-size:11px;text-transform:uppercase;letter-spacing:.14em;color:var(--muted);font-weight:600}
.ring-side .c{margin-top:4px;font-size:.86rem;color:#dbe7f5}
.ring-side .badge{margin-top:10px}
.notice{display:flex;gap:12px;align-items:flex-start;margin-top:34px;padding:16px 18px;border-radius:14px;border:1px solid rgba(251,191,36,.35);background:rgba(251,191,36,.08);color:#fde68a;font-size:.88rem;line-height:1.6}
.notice .ic{margin-top:2px;color:#fcd34d}
section.block{padding:64px 0 0}
.sec-head{max-width:720px;margin-bottom:28px}
.sec-head h2{margin-top:14px}
.sec-head p{margin-top:12px;font-size:.95rem;color:rgba(203,213,225,.88)}
.grid-caps{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(212px,100%),1fr));gap:14px}
.cap{padding:20px}
.cap .top{display:flex;align-items:center;justify-content:space-between}
.num-badge{display:flex;width:40px;height:40px;align-items:center;justify-content:center;border-radius:12px;background:linear-gradient(145deg,rgba(34,211,238,.18),rgba(139,92,246,.14));border:1px solid rgba(34,211,238,.28);color:var(--cyan2);font-family:var(--mono);font-size:.78rem;font-weight:700;letter-spacing:.06em}
.step-num{font-family:var(--mono);font-size:.72rem;color:var(--cyan2);letter-spacing:.1em}
.cap h3{margin-top:14px;overflow-wrap:break-word;hyphens:auto}
.cap p{margin-top:8px;font-size:.8rem;line-height:1.6;color:var(--muted)}
.grid-how{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(280px,100%),1fr));gap:14px}
.how{padding:22px;display:flex;flex-direction:column;gap:0}
.how .top{display:flex;align-items:center;gap:10px}
.how h3{margin-top:14px;overflow-wrap:break-word;hyphens:auto}
.how p{margin-top:8px;font-size:.85rem;line-height:1.6;color:var(--muted)}
.table-wrap{overflow-x:auto;border-radius:14px}
table{width:100%;border-collapse:separate;border-spacing:0;font-size:.84rem}
th{text-align:left;font-size:.67rem;text-transform:uppercase;letter-spacing:.1em;color:var(--dim);font-weight:700;padding:11px 14px;border-bottom:1px solid var(--border);white-space:nowrap}
td{padding:11px 14px;border-bottom:1px solid rgba(103,140,196,.09);vertical-align:middle}
tr:last-child td{border-bottom:none}
.mono{font-family:var(--mono)}
.table-wrap .mono{font-size:.72rem;color:#94a3b8}
.preview-head{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;padding:14px 18px;border-bottom:1px solid rgba(255,255,255,.05)}
.preview-head .org{display:flex;align-items:center;gap:8px;font-size:.88rem;font-weight:600;color:#e2e8f0}
.preview-foot{padding:12px 18px;font-size:.72rem;color:var(--dim)}
.safety-grid{display:grid;grid-template-columns:1fr 1fr;gap:16px}
.safety-col{display:grid;gap:16px;align-content:start}
.card-pad{padding:26px}
.card-pad > p{margin-top:10px;font-size:.88rem;color:var(--muted)}
.check-list{display:grid;gap:10px;margin-top:18px;font-size:.86rem;color:#dbe7f5}
.check-list li{display:flex;align-items:flex-start;gap:10px}
.check-list .ic{margin-top:3px;color:var(--cyan2)}
.assess-list{display:grid;grid-template-columns:1fr 1fr;gap:8px 18px;margin-top:18px;font-size:.82rem;color:#d7e1ee}
.assess-list li{display:flex;align-items:flex-start;gap:8px}
.dot{margin-top:7px;width:6px;height:6px;border-radius:50%;background:var(--cyan);flex:none}
.method-p{margin-top:12px;font-size:.84rem;line-height:1.65;color:rgba(203,213,225,.86)}
.quick-grid{display:grid;grid-template-columns:1.05fr .95fr;gap:16px}
.code{margin-top:16px;padding:16px 18px;border-radius:12px;border:1px solid var(--border);background:rgba(3,8,17,.85);font-family:var(--mono);font-size:.78rem;line-height:1.9;color:#cfe3f5;overflow-x:auto}
.code .c{color:#5f7591}
.code .p{color:#67e8f9;user-select:none}
.stack-list{display:grid;gap:10px;margin-top:18px;font-size:.86rem;color:#dbe7f5}
.stack-list li{display:flex;align-items:flex-start;gap:10px}
.stack-list .ic{margin-top:3px;color:var(--cyan2)}
.stack-list small{display:block;color:var(--dim);font-size:.74rem}
footer{margin-top:72px;border-top:1px solid rgba(255,255,255,.05);padding:34px 0 30px}
.foot-grid{display:flex;flex-wrap:wrap;justify-content:space-between;gap:20px;align-items:flex-start}
.foot-copy{max-width:420px;margin-top:10px;font-size:.78rem;line-height:1.65;color:var(--dim)}
.foot-links{display:flex;flex-wrap:wrap;gap:6px 18px;font-size:.82rem;color:#a9b8cc}
.foot-links a:hover{color:var(--cyan2)}
.foot-bottom{display:flex;flex-wrap:wrap;justify-content:space-between;gap:10px;margin-top:24px;padding-top:16px;border-top:1px solid rgba(255,255,255,.05);font-size:.72rem;color:var(--dim)}
@media (max-width:960px){.hero-grid,.safety-grid,.quick-grid{grid-template-columns:1fr}.hero{padding-top:44px}.hero-visual{max-width:560px}}
@media (max-width:560px){.assess-list{grid-template-columns:1fr}.score-top{grid-template-columns:1fr 1fr 1fr}.card-pad{padding:20px}.ring-row{flex-direction:column;align-items:flex-start}.landing-pad section.block{padding-top:48px}}
@media (max-width:480px){.wrap{padding:0 16px}.nav{gap:8px}.brand{gap:8px;font-size:.92rem}.brand-mark{width:30px;height:30px}.nav-actions{gap:6px}select.lang{font-size:.72rem;padding:5px 4px}.nav-actions .btn-sm{padding:5px 8px}.score-head{flex-wrap:wrap}.score-top{grid-template-columns:1fr}.eyebrow{letter-spacing:.12em}h1{font-size:1.9rem;overflow-wrap:break-word}.hero-cta .btn{white-space:normal;max-width:100%}}
@media (prefers-reduced-motion:reduce){html{scroll-behavior:auto}*,*::before,*::after{transition-duration:.001ms!important;animation-duration:.001ms!important}}
:focus-visible{outline:2px solid rgba(34,211,238,.7);outline-offset:2px;border-radius:6px}
`.trim();

const iconGithub = ICON_GITHUB.replace('class="ic"', 'class="ic gh-ic"');
const findings: [string, string, string, string, string][] = [
  ["critical", "cat.secret_exposure", "portal/src/config.ts", "in_progress", "100"],
  ["high", "cat.network_exposure", "203.0.113.20:3306", "open", "89"],
  ["high", "cat.certificate_expiration", "status.nordicdigital.example", "open", "80"],
  ["medium", "cat.http_security", "app.nordicdigital.example", "open", "55"],
  ["low", "cat.email_authentication", "nordicdigital.example", "open", "27"],
];

const capCards = Array.from({ length: 10 }, (_, i) => {
  const n = i + 1;
  return `<article class="panel cap"><div class="top"><span class="num-badge">${String(n).padStart(2, "0")}</span></div><h3 data-i18n="cap.${n}.title">${esc(t(`cap.${n}.title`))}</h3><p data-i18n="cap.${n}.desc">${esc(t(`cap.${n}.desc`))}</p></article>`;
}).join("\n          ");

const howCards = Array.from({ length: 6 }, (_, i) => {
  const n = i + 1;
  return `<article class="panel how"><div class="top"><span class="num-badge">${String(n).padStart(2, "0")}</span></div><h3 data-i18n="how.${n}.title">${esc(t(`how.${n}.title`))}</h3><p data-i18n="how.${n}.desc">${esc(t(`how.${n}.desc`))}</p></article>`;
}).join("\n          ");

const policyItems = Array.from({ length: 6 }, (_, i) => {
  const n = i + 1;
  return `<li>${ICON_CHECK}<span data-i18n="scanpolicy.${n}">${esc(t(`scanpolicy.${n}`))}</span></li>`;
}).join("\n                ");

const pointItems = Array.from({ length: 4 }, (_, i) => {
  const n = i + 1;
  return `<li>${ICON_CHECK}<span data-i18n="method.point_${n}">${esc(t(`method.point_${n}`))}</span></li>`;
}).join("\n                ");

const assessItems = Array.from({ length: 13 }, (_, i) => {
  const n = i + 1;
  return `<li><span class="dot"></span><span data-i18n="assess.${n}">${esc(t(`assess.${n}`))}</span></li>`;
}).join("\n              ");

const findingRows = findings.map(([sev, catKey, asset, status, risk]) => {
  return `<tr><td><span class="badge sev-${sev}" data-i18n="sev.${sev}">${esc(t(`sev.${sev}`))}</span></td><td><span data-i18n="${catKey}">${esc(t(catKey))}</span></td><td class="mono">${esc(asset)}</td><td><span class="chip" data-i18n="fstatus.${status}">${esc(t(`fstatus.${status}`))}</span></td><td class="mono">${esc(risk)}</td></tr>`;
}).join("\n                ");

const year = new Date().getFullYear();

const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CyberForWhat — External Attack Surface Management</title>
<meta name="description" content="CyberForWhat is an External Attack Surface Management platform. Discover internet-facing assets, assess DNS, email, TLS, HTTP, network and secret exposure, monitor changes and generate reports.">
<meta name="theme-color" content="#04080f">
<style>${css}</style>
</head>
<body>
<div class="cfw-bg" aria-hidden="true"></div>
<div class="cfw-grid" aria-hidden="true"></div>

<header>
  <div class="wrap nav">
    <a class="brand" href="#top" aria-label="CyberForWhat">
      <span class="brand-mark">${ICON_SHIELD}</span>
      <span>CyberFor<b>What</b></span>
    </a>
    <nav class="nav-links" aria-label="Main" data-i18n-aria="pages.aria_main">
      <a href="#platform" data-i18n="nav.platform">${esc(t("nav.platform"))}</a>
      <a href="#capabilities" data-i18n="nav.capabilities">${esc(t("nav.capabilities"))}</a>
      <a href="#how-it-works" data-i18n="nav.how_it_works">${esc(t("nav.how_it_works"))}</a>
      <a href="#safety" data-i18n="pages.nav_safety">${esc(t("pages.nav_safety"))}</a>
      <a href="#quickstart" data-i18n="pages.nav_quickstart">${esc(t("pages.nav_quickstart"))}</a>
    </nav>
    <div class="nav-actions">
      <select id="langSel" class="lang" aria-label="Language" data-i18n-aria="pages.aria_lang">
        ${LOCALES.map((l) => `<option value="${l}">${esc(LOCALE_NAMES[l])}</option>`).join("")}
      </select>
      <a class="btn btn-sm" href="${REPO_URL}" rel="noopener">${ICON_GITHUB}<span class="gh-text">GitHub</span></a>
    </div>
  </div>
</header>

<main id="top">
  <section class="hero">
    <div class="wrap">
      <div class="hero-grid">
        <div>
          <span class="eyebrow" data-i18n="pages.eyebrow">${esc(t("pages.eyebrow"))}</span>
          <h1><span data-i18n="hero.title_1">${esc(t("hero.title_1"))}</span><br><span class="grad" data-i18n="hero.title_2">${esc(t("hero.title_2"))}</span></h1>
          <p class="sub" data-i18n="hero.subtitle">${esc(t("hero.subtitle"))}</p>
          <div class="hero-cta">
            <a class="btn btn-primary btn-lg" href="${REPO_URL}" rel="noopener">${ICON_GITHUB}<span data-i18n="pages.repo_cta">${esc(t("pages.repo_cta"))}</span></a>
            <a class="btn btn-lg" href="#quickstart"><span data-i18n="pages.quick_title">${esc(t("pages.quick_title"))}</span>${ICON_ARROW}</a>
          </div>
          <ul class="pills">
            <li><span class="pill-ic">${ICON_SHIELD}</span><span data-i18n="hero.pill_1">${esc(t("hero.pill_1"))}</span></li>
            <li><span class="pill-ic">${ICON_ALERT}</span><span data-i18n="hero.pill_2">${esc(t("hero.pill_2"))}</span></li>
            <li><span class="pill-ic">${ICON_CHECK}</span><span data-i18n="hero.pill_3">${esc(t("hero.pill_3"))}</span></li>
          </ul>
          <div class="stats">
            <span data-i18n="hero.stat_1">${esc(t("hero.stat_1"))}</span>
            <span data-i18n="hero.stat_2">${esc(t("hero.stat_2"))}</span>
            <span data-i18n="hero.stat_3">${esc(t("hero.stat_3"))}</span>
          </div>
        </div>
        <div class="hero-visual">
          <div class="panel score-card">
            <div class="score-head">
              <span class="eyebrow" data-i18n="prev.badge">${esc(t("prev.badge"))}</span>
              <span class="chip chip-warn">DEMO</span>
            </div>
            <div class="panel-soft ring-row">
              <div class="ring">
                <svg viewBox="0 0 120 120" aria-hidden="true">
                  <circle cx="60" cy="60" r="50" fill="none" stroke="rgba(148,163,184,0.14)" stroke-width="9"/>
                  <circle cx="60" cy="60" r="50" fill="none" stroke="url(#scoreGrad)" stroke-width="9" stroke-linecap="round" stroke-dasharray="228.08 314.16"/>
                  <defs><linearGradient id="scoreGrad" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#67e8f9"/><stop offset="100%" stop-color="#8b5cf6"/></linearGradient></defs>
                </svg>
                <div class="ring-in"><div class="num">72.6</div><div class="cap"><span data-i18n="dash.grade">${esc(t("dash.grade"))}</span> C</div></div>
              </div>
              <div class="ring-side">
                <div class="t" data-i18n="prev.score">${esc(t("prev.score"))}</div>
                <div class="c"><span data-i18n="dash.coverage">${esc(t("dash.coverage"))}</span> 100%</div>
                <span class="badge sev-critical">1 <span data-i18n="prev.critical">${esc(t("prev.critical"))}</span></span>
              </div>
            </div>
            <div class="score-top">
              <div class="panel-soft kpi"><div class="k" data-i18n="prev.assets">${esc(t("prev.assets"))}</div><div class="v" style="color:#a5f3fc">19</div></div>
              <div class="panel-soft kpi"><div class="k" data-i18n="prev.services">${esc(t("prev.services"))}</div><div class="v" style="color:#f1f5f9">6</div></div>
              <div class="panel-soft kpi"><div class="k" data-i18n="prev.critical">${esc(t("prev.critical"))}</div><div class="v" style="color:#fda4af">1</div></div>
            </div>
            <p style="font-size:11px;color:var(--dim)" data-i18n="prev.demo_note">${esc(t("prev.demo_note"))}</p>
          </div>
        </div>
      </div>

      <div class="notice" role="note">
        ${ICON_ALERT}
        <span data-i18n="pages.note">${esc(t("pages.note"))}</span>
      </div>
    </div>
  </section>

  <section id="platform" class="block">
    <div class="wrap">
      <div class="sec-head">
        <span class="eyebrow" data-i18n="prev.badge">${esc(t("prev.badge"))}</span>
        <h2 data-i18n="prev.title">${esc(t("prev.title"))}</h2>
        <p data-i18n="prev.subtitle">${esc(t("prev.subtitle"))}</p>
      </div>
      <div class="panel">
        <div class="preview-head">
          <div class="org">${ICON_SHIELD} Nordic Digital Systems Oy <span class="chip" style="font-size:10px">DEMO</span></div>
          <span class="chip" data-i18n="app.nav.findings">${esc(t("app.nav.findings"))}</span>
        </div>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th data-i18n="common.severity">${esc(t("common.severity"))}</th>
                <th data-i18n="app.nav.findings">${esc(t("app.nav.findings"))}</th>
                <th data-i18n="common.asset">${esc(t("common.asset"))}</th>
                <th data-i18n="common.status">${esc(t("common.status"))}</th>
                <th data-i18n="common.risk_score">${esc(t("common.risk_score"))}</th>
              </tr>
            </thead>
            <tbody>
                ${findingRows}
            </tbody>
          </table>
        </div>
        <div class="preview-foot" data-i18n="prev.demo_note">${esc(t("prev.demo_note"))}</div>
      </div>
    </div>
  </section>

  <section id="capabilities" class="block">
    <div class="wrap">
      <div class="sec-head">
        <span class="eyebrow" data-i18n="nav.capabilities">${esc(t("nav.capabilities"))}</span>
        <h2 data-i18n="cap.title">${esc(t("cap.title"))}</h2>
        <p data-i18n="cap.subtitle">${esc(t("cap.subtitle"))}</p>
      </div>
      <div class="grid-caps">
          ${capCards}
      </div>
    </div>
  </section>

  <section id="how-it-works" class="block">
    <div class="wrap">
      <div class="sec-head">
        <span class="eyebrow" data-i18n="nav.how_it_works">${esc(t("nav.how_it_works"))}</span>
        <h2 data-i18n="how.title">${esc(t("how.title"))}</h2>
        <p data-i18n="how.subtitle">${esc(t("how.subtitle"))}</p>
      </div>
      <div class="grid-how">
          ${howCards}
      </div>
    </div>
  </section>

  <section id="safety" class="block">
    <div class="wrap">
      <div class="safety-grid">
        <div class="safety-col">
          <div class="panel card-pad">
            <span class="eyebrow" data-i18n="scanpolicy.title">${esc(t("scanpolicy.title"))}</span>
            <h2 style="margin-top:10px;font-size:1.5rem" data-i18n="scanpolicy.title">${esc(t("scanpolicy.title"))}</h2>
            <p data-i18n="scanpolicy.subtitle">${esc(t("scanpolicy.subtitle"))}</p>
            <ul class="check-list">
                ${policyItems}
            </ul>
          </div>
          <div class="panel card-pad">
            <span class="eyebrow" data-i18n="assess.title">${esc(t("assess.title"))}</span>
            <h2 style="margin-top:10px;font-size:1.5rem" data-i18n="assess.title">${esc(t("assess.title"))}</h2>
            <p data-i18n="assess.subtitle">${esc(t("assess.subtitle"))}</p>
            <ul class="assess-list">
              ${assessItems}
            </ul>
          </div>
        </div>
        <div class="panel card-pad">
          <span class="eyebrow" data-i18n="method.title">${esc(t("method.title"))}</span>
          <h2 style="margin-top:10px;font-size:1.5rem" data-i18n="method.title">${esc(t("method.title"))}</h2>
          <p data-i18n="method.subtitle">${esc(t("method.subtitle"))}</p>
          <ul class="check-list" style="margin-top:16px">
                ${pointItems}
          </ul>
          <div style="height:1px;margin:20px 0;background:linear-gradient(90deg,transparent,rgba(103,140,196,.25),transparent)"></div>
          <p class="method-p" data-i18n="method.p1">${esc(t("method.p1"))}</p>
          <p class="method-p" data-i18n="method.p2">${esc(t("method.p2"))}</p>
          <p class="method-p" data-i18n="method.p3">${esc(t("method.p3"))}</p>
          <p class="method-p" data-i18n="method.p4">${esc(t("method.p4"))}</p>
        </div>
      </div>
    </div>
  </section>

  <section id="quickstart" class="block">
    <div class="wrap">
      <div class="sec-head">
        <span class="eyebrow" data-i18n="pages.nav_quickstart">${esc(t("pages.nav_quickstart"))}</span>
        <h2 data-i18n="pages.quick_title">${esc(t("pages.quick_title"))}</h2>
        <p data-i18n="pages.quick_note">${esc(t("pages.quick_note"))}</p>
      </div>
      <div class="quick-grid">
        <div class="panel card-pad">
          <h3 data-i18n="pages.quick_title">${esc(t("pages.quick_title"))}</h3>
          <div class="code">
            <div><span class="p">$ </span>bun install</div>
            <div><span class="p">$ </span>bun run scripts/seed.ts</div>
            <div class="c"># <span data-i18n="pages.code_note1">${esc(t("pages.code_note1"))}</span></div>
            <div><span class="p">$ </span>bun run dev</div>
            <div class="c"># http://127.0.0.1:3000</div>
            <div><span class="p">$ </span>bun run tests/run.ts</div>
            <div class="c"># <span data-i18n="pages.code_note3">${esc(t("pages.code_note3"))}</span></div>
            <div><span class="p">$ </span>bun run build</div>
            <div class="c"># <span data-i18n="pages.code_note4">${esc(t("pages.code_note4"))}</span></div>
          </div>
          <p style="margin-top:14px;font-size:.78rem;color:var(--dim)">README.md ${ICON_ARROW} <a href="${REPO_URL}#readme" style="color:var(--cyan2)" rel="noopener" data-i18n="res.documentation">${esc(t("res.documentation"))}</a></p>
        </div>
        <div class="panel card-pad">
          <h3 data-i18n="pages.stack_title">${esc(t("pages.stack_title"))}</h3>
          <ul class="stack-list">
            <li>${ICON_CHECK}<span>Next.js 15 (App Router) · React 19 · TypeScript · Tailwind CSS v4</span></li>
            <li>${ICON_CHECK}<span>Three.js / React Three Fiber · d3-force · Recharts</span></li>
            <li>${ICON_CHECK}<span>SQLite via node:sqlite · scrypt auth · TOTP MFA · RBAC</span></li>
            <li>${ICON_CHECK}<span><span data-i18n="pages.stack_s4">${esc(t("pages.stack_s4"))}</span><small>English · Suomi · Svenska · Deutsch · Français · Español · Türkçe</small></span></li>
            <li>${ICON_CHECK}<span><span data-i18n="pages.stack_tests">${esc(t("pages.stack_tests"))}</span><small>bun run tests/run.ts</small></span></li>
          </ul>
        </div>
      </div>
    </div>
  </section>
</main>

<footer>
  <div class="wrap">
    <div class="foot-grid">
      <div>
        <a class="brand" href="#top" aria-label="CyberForWhat">
          <span class="brand-mark">${ICON_SHIELD}</span>
          <span>CyberFor<b>What</b></span>
        </a>
        <p class="foot-copy" data-i18n="footer.copy">${esc(t("footer.copy"))}</p>
      </div>
      <div class="foot-links">
        <a href="${REPO_URL}" rel="noopener">GitHub</a>
        <a href="${REPO_URL}#readme" rel="noopener" data-i18n="res.documentation">${esc(t("res.documentation"))}</a>
        <a href="${REPO_URL}/issues" rel="noopener" data-i18n="pages.issues">${esc(t("pages.issues"))}</a>
        <a href="#top" data-i18n="pages.top">${esc(t("pages.top"))}</a>
      </div>
    </div>
    <div class="foot-bottom">
      <span>© ${year} CyberForWhat</span>
      <span data-i18n="prev.demo_note">${esc(t("prev.demo_note"))}</span>
    </div>
  </div>
</footer>

<script>
const DICTS = ${JSON.stringify(dicts).replace(/</g, "\\u003c")};
(function () {
  var supported = ${JSON.stringify(LOCALES)};
  var sel = document.getElementById("langSel");
  var saved = null;
  try { saved = localStorage.getItem("cfw_locale"); } catch (e) {}
  var param = null;
  try { param = new URLSearchParams(location.search).get("lang"); } catch (e) {}
  function apply(l) {
    if (supported.indexOf(l) < 0) l = "en";
    var d = DICTS[l] || DICTS.en;
    document.documentElement.lang = l;
    document.title = "CyberForWhat — " + (d["brand.tagline"] || DICTS.en["brand.tagline"]);
    var nodes = document.querySelectorAll("[data-i18n]");
    for (var i = 0; i < nodes.length; i++) {
      var k = nodes[i].getAttribute("data-i18n");
      var v = d[k] !== undefined ? d[k] : DICTS.en[k];
      if (v !== undefined) nodes[i].textContent = v;
    }
    var ariaNodes = document.querySelectorAll("[data-i18n-aria]");
    for (var j = 0; j < ariaNodes.length; j++) {
      var ak = ariaNodes[j].getAttribute("data-i18n-aria");
      var av = d[ak] !== undefined ? d[ak] : DICTS.en[ak];
      if (av !== undefined) ariaNodes[j].setAttribute("aria-label", av);
    }
    if (sel) sel.value = l;
    try { localStorage.setItem("cfw_locale", l); } catch (e) {}
  }
  if (sel) sel.addEventListener("change", function () { apply(sel.value); });
  apply(param || saved || "en");
})();
</script>
</body>
</html>
`;

const outDir = path.join(process.cwd(), "docs");
fs.mkdirSync(outDir, { recursive: true });
fs.writeFileSync(path.join(outDir, "index.html"), html, "utf8");
fs.writeFileSync(path.join(outDir, ".nojekyll"), "", "utf8");
console.log(`docs/index.html written (${(Buffer.byteLength(html) / 1024).toFixed(1)} KB), locales: ${LOCALES.join(", ")}`);
