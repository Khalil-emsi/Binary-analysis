// binspect — deck de soutenance (FR, ~15 min, 15 diapositives)
// Ton académique et sobre : fond clair, titres sérif, captures légendées.
const pptxgen = require("pptxgenjs");
const sharp = require("sharp");

// ---------- palette sobre ----------
const C = {
  bg: "FFFFFF",
  ink: "1A2430",     // texte principal (ardoise quasi noire)
  muted: "5B6772",   // légendes, labels
  accent: "1E6E5C",  // vert-pétrole sobre (clin d'œil EMSI, sans néon)
  accent2: "9A3B2E", // terracotta sobre pour les points d'attention
  light: "F2F5F4",   // fond de regroupement discret
  line: "D3DAD8",    // filets fins
};
const TITLE = "Cambria";
const BODY = "Calibri";
const MONO = "Consolas";

const pres = new pptxgen();
pres.layout = "LAYOUT_WIDE"; // 13.33 x 7.5
pres.author = "Khalil Aaraba";
pres.title = "Soutenance de stage — binspect";

// ---------- helpers image (ratio préservé + cadre fin) ----------
async function fit(slide, path, x, y, maxW, maxH, align = "left") {
  const m = await sharp(path).metadata();
  const r = m.width / m.height;
  let w = maxW, h = w / r;
  if (h > maxH) { h = maxH; w = h * r; }
  let px = x;
  if (align === "center") px = x + (maxW - w) / 2;
  if (align === "right") px = x + (maxW - w);
  slide.addImage({ path, x: px, y, w, h });
  slide.addShape(pres.shapes.RECTANGLE, {
    x: px, y, w, h, fill: { type: "none" }, line: { color: C.line, width: 0.75 },
  });
  return { x: px, y, w, h };
}

// ---------- helpers texte ----------
function partLabel(slide, text) {
  slide.addText(text.toUpperCase(), {
    x: 0.7, y: 0.42, w: 12, h: 0.3, fontFace: BODY, fontSize: 12, bold: true,
    color: C.accent, charSpacing: 2, isTextBox: true, margin: 0,
  });
}
function slideTitle(slide, text) {
  slide.addText(text, {
    x: 0.7, y: 0.72, w: 12, h: 0.85, fontFace: TITLE, fontSize: 29, bold: true,
    color: C.ink, isTextBox: true, margin: 0, valign: "top",
  });
}
function header(slide, label, title) {
  slide.background = { color: C.bg };
  partLabel(slide, label);
  slideTitle(slide, title);
}
function footer(slide, n) {
  slide.addText("Soutenance de stage · binspect — K. Aaraba", {
    x: 0.7, y: 7.08, w: 8, h: 0.3, fontFace: BODY, fontSize: 9, color: C.muted, isTextBox: true, margin: 0,
  });
  slide.addText(`${n} / 15`, {
    x: 11.9, y: 7.08, w: 0.9, h: 0.3, fontFace: BODY, fontSize: 9, color: C.muted, isTextBox: true, margin: 0, align: "right",
  });
}
function body(slide, text, x, y, w, h, o = {}) {
  slide.addText(text, {
    x, y, w, h, fontFace: o.mono ? MONO : BODY, fontSize: o.size || 15, color: o.color || C.ink,
    isTextBox: true, margin: 0, valign: o.valign || "top", align: o.align || "left",
    bold: !!o.bold, italic: !!o.italic, lineSpacingMultiple: o.lsm || 1.12,
  });
}
function caption(slide, text, x, y, w) {
  slide.addText(text, {
    x, y, w, h: 0.3, fontFace: BODY, fontSize: 10.5, italic: true, color: C.muted,
    isTextBox: true, margin: 0, align: "left",
  });
}
function bullets(slide, items, x, y, w, h, o = {}) {
  slide.addText(
    items.map((t, i) => {
      const item = typeof t === "string" ? { text: t } : t;
      return { text: item.text, options: {
        bullet: { characterCode: "2013" }, // en-dash bullet, sober
        color: item.color || o.color || C.ink, bold: !!item.bold,
        breakLine: i < items.length - 1, paraSpaceAfter: o.gap != null ? o.gap : 9,
        indentLevel: item.sub ? 1 : 0,
      } };
    }),
    { x, y, w, h, fontFace: BODY, fontSize: o.size || 14.5, color: o.color || C.ink,
      isTextBox: true, margin: 0, valign: "top", lineSpacingMultiple: 1.08 }
  );
}
function panel(slide, x, y, w, h) {
  slide.addShape(pres.shapes.ROUNDED_RECTANGLE, {
    x, y, w, h, fill: { color: C.light }, line: { color: C.line, width: 0.75 }, rectRadius: 0.06,
  });
}

(async () => {
  // =====================================================================
  // 1. PAGE DE TITRE (mirroir sobre de la couverture du rapport)
  // =====================================================================
  {
    const s = pres.addSlide();
    s.background = { color: C.bg };
    s.addImage({ path: "images/logo_emsi.png", x: 0.7, y: 0.55, w: 3.6, h: 3.6 / 4.571 });
    s.addImage({ path: "images/logo_honoris.png", x: 11.0, y: 0.62, w: 1.6, h: 1.6 / 2.1 });

    body(s, "Rapport de stage — Soutenance", 0.7, 2.15, 12, 0.4, { size: 15, color: C.muted });
    s.addText("Conception d'un outil d'analyse statique et d'inspection\nde binaires exécutables (ELF / PE) en interface terminal", {
      x: 0.7, y: 2.6, w: 12, h: 1.5, fontFace: TITLE, fontSize: 30, bold: true, color: C.ink,
      isTextBox: true, margin: 0, lineSpacingMultiple: 1.05,
    });
    s.addText([
      { text: "binspect", options: { bold: true, color: C.accent } },
      { text: "   ·   Rust · ratatui · iced-x86 · object", options: { color: C.muted } },
    ], { x: 0.7, y: 4.05, w: 12, h: 0.5, fontFace: MONO, fontSize: 16, isTextBox: true, margin: 0 });

    // bloc informations
    panel(s, 0.7, 4.95, 11.93, 1.75);
    body(s, "Réalisé par", 1.0, 5.15, 3, 0.3, { size: 11, bold: true, color: C.accent });
    body(s, "Khalil Aaraba", 1.0, 5.45, 5, 0.4, { size: 17, bold: true });
    body(s, "4ème année — Ingénierie Informatique et Réseaux\nSpécialité Cybersécurité · EMSI Rabat · 2025/2026", 1.0, 5.85, 6, 0.7, { size: 13, color: C.muted });
    body(s, "Encadrant externe", 7.4, 5.15, 4, 0.3, { size: 11, bold: true, color: C.accent });
    body(s, "Anass Benhachimi", 7.4, 5.45, 5, 0.4, { size: 17, bold: true });
    body(s, "Entreprise d'accueil : VNEPIA SARL\nStage du 06/07/2026 au 21/08/2026", 7.4, 5.85, 5.2, 0.7, { size: 13, color: C.muted });

    s.addNotes(
`⏱ 0:00 – 0:40
Se présenter, annoncer le sujet : un outil d'analyse statique de binaires ELF et PE, en terminal, développé chez VNEPIA.
Rester bref : le titre et le contexte, pas plus. Enchaîner sur le plan.`);
  }

  // =====================================================================
  // 2. PLAN
  // =====================================================================
  {
    const s = pres.addSlide();
    header(s, "Plan", "Plan de la présentation");
    footer(s, 2);
    const left = [
      "Contexte et problématique",
      "Objectifs du projet",
      "Étude de l'existant et positionnement",
      "Notions de rétro-ingénierie",
      "Architecture technique",
    ];
    const right = [
      "Fonctionnalités : les sept panneaux",
      "Démonstration guidée",
      "Validation : banc d'essai",
      "Limites et perspectives",
      "Conclusion",
    ];
    const draw = (arr, x, start) => arr.forEach((t, i) => {
      const y = 2.05 + i * 0.9;
      s.addText(String(start + i), {
        x, y, w: 0.6, h: 0.6, fontFace: TITLE, fontSize: 24, bold: true, color: C.accent,
        isTextBox: true, margin: 0, valign: "middle",
      });
      body(s, t, x + 0.75, y, 5.1, 0.6, { size: 17, valign: "middle" });
    });
    draw(left, 0.9, 1);
    draw(right, 6.9, 6);

    s.addNotes(
`⏱ 0:40 – 1:10
Donner la structure : problème → objectifs → existant → rappels de rétro-ingénierie → architecture → fonctionnalités → une démonstration réelle → validation → limites et suite.
Annoncer qu'une démonstration guidée sur un échantillon occupe le cœur de l'exposé.`);
  }

  // =====================================================================
  // 3. CONTEXTE ET PROBLÉMATIQUE
  // =====================================================================
  {
    const s = pres.addSlide();
    header(s, "Partie 1 · Contexte", "Le triage de binaires : deux extrêmes mal adaptés");
    footer(s, 3);

    body(s, "Face à un exécutable inconnu, la première étape n'est pas l'analyse complète mais le triage : déterminer rapidement son format, ses capacités probables et son niveau de suspicion, pour décider s'il mérite une investigation approfondie.",
      0.7, 1.75, 11.9, 0.9, { size: 15, color: C.ink });

    panel(s, 0.7, 2.85, 5.85, 3.5);
    body(s, "Plateformes d'analyse approfondie", 1.0, 3.05, 5.3, 0.4, { size: 16, bold: true, color: C.accent });
    body(s, "IDA Pro · Ghidra · Binary Ninja", 1.0, 3.45, 5.3, 0.3, { size: 12, italic: true, color: C.muted });
    bullets(s, [
      "Désassemblage complet, décompilation, graphe de flot",
      "Plusieurs dizaines de secondes avant le premier résultat",
      "Interface dense, pensée pour des experts",
    ], 1.0, 3.9, 5.25, 2.2, { size: 13.5 });

    panel(s, 6.78, 2.85, 5.85, 3.5);
    body(s, "Utilitaires en ligne de commande", 7.08, 3.05, 5.3, 0.4, { size: 16, bold: true, color: C.accent });
    body(s, "strings · readelf · objdump · nm · ldd", 7.08, 3.45, 5.3, 0.3, { size: 12, italic: true, color: C.muted });
    bullets(s, [
      "Instantanés, mais une seule question par outil",
      "Le plus souvent un seul format (readelf ignore le PE)",
      "Sortie brute à recouper mentalement",
    ], 7.08, 3.9, 5.25, 2.2, { size: 13.5 });

    body(s, "binspect se place dans l'intervalle : offrir en une commande, dans un terminal, la vue d'ensemble nécessaire au triage — pour les deux formats à la fois.",
      0.7, 6.55, 11.9, 0.5, { size: 14.5, bold: true, color: C.ink });

    s.addNotes(
`⏱ 1:10 – 2:15
Poser le problème : le triage, décider vite si un fichier mérite une analyse approfondie.
Deux familles d'outils, deux défauts opposés : les plateformes lourdes (trop coûteuses pour un premier regard) et les utilitaires Unix (instantanés mais fragmentés, un par format).
binspect vise l'espace entre les deux — insister sur « une commande, deux formats ».`);
  }

  // =====================================================================
  // 4. OBJECTIFS
  // =====================================================================
  {
    const s = pres.addSlide();
    header(s, "Partie 2 · Objectifs", "Objectifs du projet");
    footer(s, 4);

    body(s, "Réunir dans une interface unique, pilotée au clavier, les vues indispensables au triage d'un binaire — sans jamais l'exécuter.",
      0.7, 1.7, 11.9, 0.55, { size: 15, italic: true, color: C.muted });

    const objs = [
      ["Identifier", "le format (ELF/PE), l'architecture, le point d'entrée, les sections et leurs permissions — de façon unifiée."],
      ["Extraire", "les chaînes ASCII et UTF-16, puis les références vers l'extérieur : URL, adresses IP, chemins, clés de registre."],
      ["Désassembler", "le code x86/x86-64 et suivre le flot de contrôle (sauts et appels) de façon interactive."],
      ["Révéler l'intention", "d'un binaire Windows par sa table d'importations, en signalant les API souvent détournées par les malwares."],
    ];
    objs.forEach((o, i) => {
      const y = 2.5 + i * 0.83;
      s.addText(String(i + 1), {
        x: 0.7, y, w: 0.55, h: 0.55, fontFace: TITLE, fontSize: 22, bold: true, color: C.accent,
        isTextBox: true, margin: 0, valign: "top",
      });
      s.addText([
        { text: o[0] + " — ", options: { bold: true, color: C.ink } },
        { text: o[1], options: { color: C.ink } },
      ], { x: 1.35, y: y + 0.02, w: 11.2, h: 0.75, fontFace: BODY, fontSize: 15, isTextBox: true, margin: 0, lineSpacingMultiple: 1.08 });
    });

    panel(s, 0.7, 6.0, 11.93, 0.95);
    body(s, "Contrainte non négociable", 1.0, 6.15, 4, 0.3, { size: 13, bold: true, color: C.accent2 });
    body(s, "Ne jamais s'interrompre sur un fichier malformé. Ce qui ne peut être analysé est signalé ; le reste demeure accessible — indispensable face à des échantillons conçus pour mettre en échec les outils.",
      1.0, 6.45, 11.3, 0.45, { size: 13 });

    s.addNotes(
`⏱ 2:15 – 3:10
Quatre verbes : identifier, extraire, désassembler, révéler l'intention.
Insister sur la contrainte du bas : un malware corrompt parfois ses en-têtes pour faire planter les outils. binspect ouvre quand même et dit ce qu'il ne peut pas lire. C'est un choix de conception assumé, pas un détail.`);
  }

  // =====================================================================
  // 5. ÉTUDE DE L'EXISTANT / POSITIONNEMENT
  // =====================================================================
  {
    const s = pres.addSlide();
    header(s, "Partie 3 · Étude de l'existant", "Positionnement par rapport à l'existant");
    footer(s, 5);

    const hCell = (t, col) => ({ text: t, options: { bold: true, color: col || C.ink, fontFace: BODY, fontSize: 13, fill: { color: C.light }, align: "center", valign: "middle" } });
    const rHdr = (t) => ({ text: t, options: { color: C.muted, fontFace: BODY, fontSize: 12.5, bold: true, valign: "middle", fill: { color: "FFFFFF" } } });
    const cell = (t, strong) => ({ text: t, options: { color: strong ? C.accent : C.ink, bold: !!strong, fontFace: BODY, fontSize: 12.5, valign: "middle", align: "center", fill: { color: "FFFFFF" } } });

    const rows = [
      [hCell(""), hCell("Ghidra / IDA", C.accent2), hCell("strings · readelf"), hCell("binspect", C.accent)],
      [rHdr("Temps avant le 1er résultat"), cell("dizaines de s"), cell("instantané"), cell("instantané (mmap)", true)],
      [rHdr("Formats couverts"), cell("tous"), cell("un par outil"), cell("ELF + PE unifiés", true)],
      [rHdr("Vue d'ensemble"), cell("après analyse"), cell("6 commandes à recouper"), cell("7 panneaux, 1 session", true)],
      [rHdr("Interprétation de triage"), cell("profonde"), cell("aucune"), cell("API/refs annotées", true)],
      [rHdr("Environnement"), cell("graphique"), cell("terminal"), cell("terminal / SSH", true)],
      [rHdr("Décompilation, xrefs"), cell("oui", true), cell("non"), cell("non — hors périmètre")],
    ];
    s.addTable(rows, {
      x: 0.7, y: 1.85, w: 11.93, colW: [3.2, 2.9, 3.0, 2.83], rowH: [0.5, 0.52, 0.52, 0.52, 0.52, 0.52, 0.52],
      border: { type: "solid", color: C.line, pt: 1 }, fontFace: BODY, valign: "middle",
    });

    body(s, "binspect n'a pas vocation à remplacer Ghidra, mais à intervenir avant lui : décider si un fichier mérite l'analyse complète.",
      0.7, 6.05, 11.9, 0.4, { size: 14, bold: true });
    body(s, "Inspirations : btop et gitui (finition de l'interface terminal), pestudio et Detect It Easy (logique de triage), binutils (exhaustivité).",
      0.7, 6.5, 11.9, 0.4, { size: 12.5, italic: true, color: C.muted });

    s.addNotes(
`⏱ 3:10 – 4:10
Tableau à survoler, pas à lire. La colonne binspect coche « instantané, deux formats, vue d'ensemble, interprétation, terminal ».
Dernière ligne, honnête : pas de décompilation ni de xrefs — c'est volontaire, binspect se place AVANT Ghidra.
Citer les inspirations : btop/gitui montrent qu'un terminal peut être soigné ; pestudio pour l'idée du signalement d'API.`);
  }

  // =====================================================================
  // 6. NOTIONS DE RÉTRO-INGÉNIERIE
  // =====================================================================
  {
    const s = pres.addSlide();
    header(s, "Partie 4 · Fondements", "Quelques notions de rétro-ingénierie");
    footer(s, 6);

    body(s, "Comprendre un programme sans son code source. La compilation est une transformation à perte : noms, types, commentaires et structure disparaissent. On ne récupère pas la source d'un exécutable — on la reconstruit par le raisonnement.",
      0.7, 1.7, 11.9, 0.75, { size: 14.5 });

    panel(s, 0.7, 2.6, 5.85, 1.55);
    body(s, "Analyse statique", 1.0, 2.75, 5.2, 0.35, { size: 15, bold: true, color: C.accent });
    body(s, "Lire le fichier sans l'exécuter. Sûre et exhaustive, mais aveugle à ce qui n'est pas en clair.  →  binspect", 1.0, 3.12, 5.25, 0.9, { size: 13 });

    panel(s, 6.78, 2.6, 5.85, 1.55);
    body(s, "Analyse dynamique", 7.08, 2.75, 5.2, 0.35, { size: 15, bold: true, color: C.muted });
    body(s, "Exécuter sous contrôle et observer. Voit le comportement réel, mais seulement le chemin emprunté.  →  hors périmètre", 7.08, 3.12, 5.25, 0.9, { size: 13 });

    body(s, "Anatomie d'un exécutable", 0.7, 4.4, 8, 0.4, { size: 16, bold: true, color: C.ink });
    const anat = [
      ["Signature", "7F 45 4C 46 = « .ELF »  ·  4D 5A = « MZ » (PE) — identifie le format"],
      ["Sections", ".text = code (r-x) · .data (rw-) · .rodata (r--) · .bss — la géographie du fichier"],
      ["Symboles", "noms ↔ adresses ; ELF les conserve (.dynsym), le PE les met dans un fichier .pdb séparé"],
      ["Importations", "les API du système que le programme déclare utiliser = sa « table d'intention »"],
    ];
    anat.forEach((a, i) => {
      const y = 4.9 + i * 0.5;
      body(s, a[0], 0.7, y, 2.0, 0.4, { size: 13.5, bold: true, color: C.accent, mono: true, valign: "middle" });
      body(s, a[1], 2.85, y, 9.8, 0.4, { size: 13.5, valign: "middle" });
    });

    s.addNotes(
`⏱ 4:10 – 5:15
Une minute de rappels pour que tout le monde suive la démo.
Message clé n°1 : on ne « récupère » pas le code source — la compilation détruit l'information. On désassemble et on raisonne.
Message n°2 : statique (binspect) vs dynamique. Le statique est sûr mais ne voit que ce qui est en clair — c'est aussi sa limite principale.
Message n°3 : un exécutable est un conteneur — signature, sections, symboles, importations. Chaque panneau de l'outil expose l'un de ces éléments.`);
  }

  // =====================================================================
  // 7. ARCHITECTURE
  // =====================================================================
  {
    const s = pres.addSlide();
    header(s, "Partie 5 · Architecture", "Architecture : un pipeline en quatre étapes");
    footer(s, 7);

    const steps = [
      ["1", "Chargement", "Projection mémoire (mmap) : le fichier n'est jamais lu en entier. Ouverture instantanée.", "memmap2"],
      ["2", "Identification", "Signature, architecture, point d'entrée, sections, symboles, importations — interface unifiée ELF/PE.", "object"],
      ["3", "Analyses à la demande", "Chaînes, références et désassemblage calculés à la 1re visite du panneau, puis mis en cache.", "iced-x86"],
      ["4", "Restitution", "Une fonction de rendu par panneau, code couleur constant, état conservé par fichier.", "ratatui"],
    ];
    const bw = 2.83, gap = 0.2, x0 = 0.7, y0 = 2.0, bh = 2.7;
    steps.forEach((st, i) => {
      const x = x0 + i * (bw + gap);
      panel(s, x, y0, bw, bh);
      s.addText(st[0], { x: x + 0.25, y: y0 + 0.2, w: 0.6, h: 0.55, fontFace: TITLE, fontSize: 26, bold: true, color: C.accent, isTextBox: true, margin: 0 });
      body(s, st[1], x + 0.25, y0 + 0.85, bw - 0.5, 0.7, { size: 15, bold: true });
      body(s, st[2], x + 0.25, y0 + 1.5, bw - 0.5, 1.6, { size: 12 });
      body(s, st[3], x + 0.25, y0 + bh - 0.42, bw - 0.5, 0.32, { size: 12, mono: true, color: C.accent });
      if (i < 3) s.addText("→", { x: x + bw - 0.02, y: y0 + bh / 2 - 0.25, w: gap + 0.04, h: 0.5, fontFace: BODY, fontSize: 20, color: C.muted, isTextBox: true, margin: 0, align: "center", valign: "middle" });
    });

    panel(s, 0.7, 5.15, 11.93, 1.55);
    body(s, "Pourquoi Rust ?", 1.0, 5.32, 4, 0.35, { size: 15, bold: true, color: C.accent });
    body(s, "Sûreté mémoire garantie à la compilation : un binaire hostile ne peut pas exploiter l'outil qui l'examine — toute une classe de failles est écartée par construction. Résultat : un exécutable unique, sans dépendance à installer sur la machine d'analyse, appuyé sur un écosystème mature (object, iced-x86, ratatui).",
      1.0, 5.68, 11.3, 0.95, { size: 13 });

    s.addNotes(
`⏱ 5:15 – 6:15
Quatre étapes, quatre bibliothèques. Deux choix à défendre :
– mmap : on ne charge pas le fichier, seules les pages consultées sont lues → ouverture instantanée même sur un gros binaire.
– object : une seule interface pour ELF et PE → le code des sections/symboles est écrit une fois.
Rust : argument de sécurité. Un outil d'analyse de malware est lui-même une cible ; Rust supprime les failles mémoire par construction.`);
  }

  // =====================================================================
  // 8. LES SEPT PANNEAUX
  // =====================================================================
  {
    const s = pres.addSlide();
    header(s, "Partie 6 · Fonctionnalités", "Sept panneaux d'analyse");
    footer(s, 8);

    const img = await fit(s, "images/barre_fichiers.png", 0.7, 1.75, 11.93, 0.62, "left");
    caption(s, "Figure 1 — Barre de fichiers (plusieurs échantillons par session, ← →) et barre d'onglets (Tab, 1–7).", 0.7, img.y + img.h + 0.05, 11.9);

    const panels = [
      ["1", "Hex", "octets bruts (décalage · hex · ASCII) ; lire les en-têtes"],
      ["2", "Strings", "chaînes ASCII et UTF-16LE avec leur décalage"],
      ["3", "Refs", "URL, IP, chemins, clés de registre — classés et annotés"],
      ["4", "Sections", "nom, adresse, taille, permissions r/w/x colorées"],
      ["5", "Symbols", ".symtab + .dynsym : la structure du programme"],
      ["6", "Disasm", "balayage linéaire x86-64, suivi des sauts (Entrée)"],
      ["7", "Imports", "fonctions par bibliothèque ; API suspectes signalées"],
    ];
    panels.forEach((p, i) => {
      const col = i % 2, row = Math.floor(i / 2);
      const x = 0.7 + col * 6.0, y = 2.75 + row * 0.82;
      body(s, p[0], x, y, 0.4, 0.4, { size: 15, bold: true, color: C.accent, mono: true, valign: "middle" });
      s.addText([
        { text: p[1] + "  ", options: { bold: true, color: C.ink } },
        { text: p[2], options: { color: C.muted } },
      ], { x: x + 0.45, y, w: 5.4, h: 0.5, fontFace: BODY, fontSize: 13.5, isTextBox: true, margin: 0, valign: "middle" });
    });
    // ordre de lecture — pleine largeur sous les deux colonnes
    const oy = 2.75 + 4 * 0.82 + 0.05;
    body(s, "Ordre de lecture d'un analyste : ", 0.7, oy, 3.2, 0.4, { size: 13, bold: true, color: C.accent2, valign: "middle" });
    body(s, "barre d'état → Sections → Refs / Strings → Imports → Symbols → Disasm  (du plus rapide au plus coûteux).",
      3.55, oy, 9.0, 0.4, { size: 13, italic: true, color: C.muted, valign: "middle" });

    s.addNotes(
`⏱ 6:15 – 7:05
Vue d'ensemble avant la démo. Deux points :
– plusieurs fichiers par session, chacun garde son onglet et sa position ;
– l'ordre de lecture d'un analyste n'est pas l'ordre des onglets : du plus rapide (barre d'état, sections) au plus coûteux (désassemblage), qui vient en dernier pour confirmer les hypothèses.
Transition : « voyons ce que cela donne sur un échantillon réel ».`);
  }

  // =====================================================================
  // 9. DÉMONSTRATION 1/3 — HEX + SECTIONS
  // =====================================================================
  {
    const s = pres.addSlide();
    header(s, "Partie 7 · Démonstration (1/3)", "En-tête et structure : Hex et Sections");
    footer(s, 9);

    const a = await fit(s, "images/panneau_hex.png", 0.7, 1.8, 4.5, 4.4, "left");
    caption(s, "Figure 2 — Vue hexadécimale (échantillon dropper).", 0.7, a.y + a.h + 0.06, 5.2);
    const b = await fit(s, "images/panneau_sections.png", 5.55, 1.8, 4.2, 3.1, "left");
    caption(s, "Figure 3 — Table des sections.", 5.55, b.y + b.h + 0.06, 4.2);

    body(s, "Points de lecture", 10.0, 1.85, 2.7, 0.35, { size: 14, bold: true, color: C.accent });
    bullets(s, [
      "7F 45 4C 46 → « .ELF » ; octet 02 → 64 bits ; 3E → x86-64.",
      "b0 10 40 00 lu à l'envers = 0x4010b0 : le point d'entrée de la barre d'état, directement dans le fichier.",
      "5 sections de code en jaune, toutes r-x.",
      "Aucune section rwx, aucun nom exotique : disposition normale.",
    ], 10.0, 2.25, 2.7, 4.4, { size: 12, gap: 8 });

    s.addNotes(
`⏱ 7:05 – 8:05
Échantillon : dropper, un binaire de mon banc d'essai (bénin, uniquement des printf).
Hex : les 4 premiers octets sont la signature ELF ; l'octet 02 dit « 64 bits » ; et le point d'entrée affiché dans la barre d'état se lit directement dans le fichier, à l'envers (petit-boutiste). L'outil ne calcule rien, il lit.
Sections : cinq sections de code, r-x. Ce qu'on cherche et qu'on ne trouve pas ici : une section rwx (signature d'un packer), une .text minuscule, un nom bizarre.`);
  }

  // =====================================================================
  // 10. DÉMONSTRATION 2/3 — STRINGS + REFS
  // =====================================================================
  {
    const s = pres.addSlide();
    header(s, "Partie 7 · Démonstration (2/3)", "Chaînes et références : l'URL absente");
    footer(s, 10);

    const r = await fit(s, "images/panneau_refs.png", 0.7, 1.8, 11.93, 1.3, "left");
    caption(s, "Figure 4 — Panneau des références : la clé Run et les chemins de dépôt sont annotés comme indicateurs de persistance.", 0.7, r.y + r.h + 0.05, 11.9);

    const st = await fit(s, "images/panneau_strings.png", 0.7, 3.35, 4.3, 3.3, "left");
    caption(s, "Figure 5 — Extrait du panneau des chaînes.", 0.7, st.y + st.h + 0.05, 5.0);

    body(s, "Ce que l'on lit", 5.4, 3.35, 7.2, 0.35, { size: 15, bold: true, color: C.accent });
    bullets(s, [
      "106 chaînes → 6 références, dont 3 notables : clé Run (persistance), chemin Temp, dossier Startup.",
      "Le message « [stage2] decoded endpoint » annonce une adresse réseau… mais aucune URL n'apparaît.",
      "Deux « chaînes » étranges, B^^Z et Y^KMO : fragments lisibles par hasard d'un tableau d'octets encodé.",
      "L'astérisque devant « *[stage1] » est l'octet 0x2A : la clé XOR, en clair, juste avant les messages.",
    ], 5.4, 3.75, 7.2, 2.6, { size: 13, gap: 8 });

    body(s, "Un panneau de chaînes pauvre est souvent une preuve d'obfuscation, pas d'innocence.",
      5.4, 6.35, 7.2, 0.4, { size: 13.5, bold: true, color: C.accent2 });

    s.addNotes(
`⏱ 8:05 – 9:20  (diapo centrale — prendre le temps)
Refs filtre les 106 chaînes en 6 références et en annote 3 : en trois secondes, on sait que ce programme cherche à survivre au redémarrage (clé Run + dossier Startup).
Puis le piège : un message dit « decoded endpoint », mais AUCUNE URL n'apparaît — elle est encodée. Montrer B^^Z et Y^KMO : des morceaux du tableau encodé tombés par hasard dans l'imprimable. Et l'astérisque devant [stage1] est l'octet 0x2A, la clé XOR elle-même.
Leçon à énoncer : l'absence de chaîne n'est pas une preuve d'innocence.`);
  }

  // =====================================================================
  // 11. DÉMONSTRATION 3/3 — SYMBOLS + DISASM
  // =====================================================================
  {
    const s = pres.addSlide();
    header(s, "Partie 7 · Démonstration (3/3)", "Symboles et désassemblage : confirmation");
    footer(s, 11);

    const sy = await fit(s, "images/panneau_symbols.png", 0.7, 1.8, 4.1, 4.5, "left");
    caption(s, "Figure 6 — Table des symboles.", 0.7, sy.y + sy.h + 0.05, 4.5);

    const di = await fit(s, "images/panneau_disasm.png", 5.15, 1.8, 7.5, 1.8, "left");
    caption(s, "Figure 7 — Désassemblage de la section .init.", 5.15, di.y + di.h + 0.05, 7.4);

    body(s, "Ce que l'on lit", 5.15, 3.95, 7.5, 0.35, { size: 15, bold: true, color: C.accent });
    bullets(s, [
      "ENCODED_URL (32 o à 0x402120) et XOR_KEY (1 o à 0x402140) : les adresses correspondent exactement aux fragments étranges.",
      "decode_config, 124 octets : une boucle courte, pas un vrai chiffrement.",
      "test / je (en jaune) : saut suivable, cible marquée » ; Entrée y saute, Retour revient.",
      "call rax : appel indirect — cible inconnue statiquement, donc non suivable. La limite du statique sur un cas concret.",
    ], 5.15, 4.35, 7.5, 2.4, { size: 12.5, gap: 7 });

    s.addNotes(
`⏱ 9:20 – 10:25
Symbols ferme l'enquête : le binaire n'est pas strippé. On lit ENCODED_URL (32 octets à 0x402120 — exactement l'adresse des fragments) et XOR_KEY (1 octet à 0x402140). decode_config fait 124 octets : une boucle courte.
Disasm : lire test/je (saut suivable, cible marquée ») et surtout call rax — appel indirect, NON suivable : la limite fondamentale du statique, sur un cas réel.
Conclusion : sans exécuter une instruction, on a l'URL cachée, la clé et la fonction qui les combine.`);
  }

  // =====================================================================
  // 12. IMPORTS
  // =====================================================================
  {
    const s = pres.addSlide();
    header(s, "Partie 7 · Fonctionnalités", "Table des importations et signalement d'intention");
    footer(s, 12);

    const im = await fit(s, "images/panneau_imports.png", 0.7, 1.85, 5.5, 1.5, "left");
    caption(s, "Figure 8 — Importations de dropper : seule la libc, aucune fonction réseau ni d'écriture.", 0.7, im.y + im.h + 0.05, 5.5);

    bullets(s, [
      "Sur dropper (ELF) : uniquement printf, puts, strlen, __stack_chk_fail.",
      "Aucune fonction réseau, fichier ou exécution : les comportements annoncés ne sont pas implémentés.",
      "C'est la preuve, par les importations, que l'échantillon est un leurre.",
    ], 0.7, 3.75, 5.5, 2.6, { size: 13, gap: 9 });

    panel(s, 6.5, 1.85, 6.13, 4.9);
    body(s, "Le cas des exécutables PE (Windows)", 6.8, 2.05, 5.6, 0.4, { size: 15, bold: true, color: C.accent });
    body(s, "Presque toute action passe par une API documentée : la table d'importations est la lecture la plus rentable du triage.",
      6.8, 2.5, 5.55, 0.7, { size: 13 });
    body(s, "VirtualAllocEx + WriteProcessMemory + CreateRemoteThread\n= injection de code dans un processus tiers",
      6.8, 3.25, 5.55, 0.75, { size: 12.5, mono: true, color: C.accent2 });
    body(s, "≈ 50 API classées par comportement :", 6.8, 4.1, 5.55, 0.35, { size: 13, bold: true });
    body(s, "injection · mémoire exécutable · résolution dynamique d'API · persistance (registre, service) · anti-débogage · capture clavier · réseau · exécution · privilèges. Variantes A/W normalisées, raison affichée.",
      6.8, 4.45, 5.55, 1.1, { size: 12.5, color: C.muted });
    body(s, "Signalé ≠ malveillant : installateurs, antivirus et débogueurs importent les mêmes API. C'est la combinaison qui compte ; l'outil affiche la raison, jamais un verdict.",
      6.8, 5.65, 5.55, 0.95, { size: 12.5, bold: true });

    s.addNotes(
`⏱ 10:25 – 11:20
Gauche : sur dropper, seulement la libc. Pas de socket, pas de fopen, pas de system → le programme n'a PAS les moyens de ce qu'il annonce. C'est ainsi qu'on distingue capacités déclarées et capacités réelles.
Droite : sous Windows, panneau le plus rentable. Exemple canonique : ces trois API ensemble = injection de processus.
Point de méthode à défendre : signalé n'est pas malveillant. Un débogueur importe WriteProcessMemory. L'outil donne la raison, l'analyste juge.`);
  }

  // =====================================================================
  // 13. VALIDATION — BANC D'ESSAI
  // =====================================================================
  {
    const s = pres.addSlide();
    header(s, "Partie 8 · Validation", "Un banc d'essai de triage : trois binaires");
    footer(s, 13);

    body(s, "On ne manipule pas de vrais malwares en stage. Trois programmes C imitent l'apparence statique de comportements malveillants sans en avoir aucun (uniquement des printf ; adresses IP des plages de documentation RFC 5737).",
      0.7, 1.7, 11.9, 0.7, { size: 13.5, italic: true, color: C.muted });

    const samples = [
      ["dropper", C.accent2, "Persistance (clé Run, Startup), chemin de dépôt Temp, URL de second étage encodée par XOR.", "Ressemble à un dropper et en cache l'adresse — mais n'en a pas les capacités."],
      ["beacon", C.ink, "Deux URL, trois IP codées en dur, agent utilisateur contrefait, boucle de reconnexion avec jitter.", "Infrastructure C2 avec repli. 127.0.0.1 présent mais volontairement non signalé."],
      ["control", C.accent, "Compteur de mots ordinaire. Chemins système, libc — des artefacts, mais aucun notable.", "Propre. Le témoin qui prouve que l'outil ne rend pas tout alarmant."],
    ];
    samples.forEach((sm, i) => {
      const x = 0.7 + i * 4.04;
      panel(s, x, 2.55, 3.85, 3.4);
      body(s, sm[0], x + 0.28, 2.72, 3.3, 0.45, { size: 19, bold: true, color: sm[1], mono: true });
      body(s, sm[2], x + 0.28, 3.3, 3.3, 1.5, { size: 12.5 });
      body(s, "Verdict", x + 0.28, 4.75, 3.3, 0.3, { size: 11, bold: true, color: C.muted });
      body(s, sm[3], x + 0.28, 5.05, 3.3, 0.85, { size: 12.5, italic: true });
    });

    body(s, "Retour d'expérience : construire le banc d'essai a révélé un vrai bug — le chemin du dossier Startup contient des espaces, que le classificateur rejetait comme du bruit. Corrigé, et couvert par un test de non-régression.",
      0.7, 6.15, 11.9, 0.7, { size: 12.5 });

    s.addNotes(
`⏱ 11:20 – 12:20
Pourquoi un banc d'essai : pas de vrais malwares en stage, mais il faut valider. Trois programmes bénins imitant l'apparence d'un dropper, d'un beacon, et un témoin propre.
Le témoin est essentiel : un outil qui rend tout rouge est inutile. Sur control, les chemins sont identifiés mais pas annotés.
Anecdote à raconter : en construisant le banc, j'ai découvert que mon classificateur rejetait « Start Menu\\Programs\\Startup » à cause des espaces. Bug réel, trouvé avant la première utilisation, aujourd'hui couvert par un test.`);
  }

  // =====================================================================
  // 14. LIMITES ET PERSPECTIVES
  // =====================================================================
  {
    const s = pres.addSlide();
    header(s, "Partie 9 · Limites et perspectives", "Limites et perspectives");
    footer(s, 14);

    panel(s, 0.7, 1.85, 5.85, 4.95);
    body(s, "Limites", 1.0, 2.02, 5, 0.4, { size: 16, bold: true, color: C.accent2 });
    body(s, "Fondamentales — inhérentes à tout outil statique", 1.0, 2.42, 5.3, 0.3, { size: 11.5, italic: true, color: C.muted });
    bullets(s, [
      "Pas de code source depuis un .exe : la compilation est à perte ; un décompilateur produit un pseudo-code, jamais l'original.",
      "Ne voit que ce qui est en clair : packers, chaînes chiffrées et API résolues à l'exécution échappent à l'analyse.",
      "Capacité ≠ comportement : une importation prouve la présence du code, pas son exécution.",
    ], 1.0, 2.78, 5.3, 2.1, { size: 12, gap: 6 });
    body(s, "De périmètre — levables par du travail", 1.0, 5.02, 5.3, 0.3, { size: 11.5, italic: true, color: C.muted });
    bullets(s, [
      "Désassemblage x86/x86-64 seulement (ARM64 identifié, non désassemblé).",
      "Exécutables .NET (bytecode CIL) non détectés ; pas de références croisées ni de découpage en fonctions.",
    ], 1.0, 5.38, 5.3, 1.3, { size: 12, gap: 6 });

    panel(s, 6.78, 1.85, 5.85, 4.95);
    body(s, "Perspectives", 7.08, 2.02, 5, 0.4, { size: 16, bold: true, color: C.accent });
    body(s, "Un projet que je poursuis au-delà du stage", 7.08, 2.42, 5.3, 0.3, { size: 11.5, italic: true, color: C.muted });
    bullets(s, [
      { text: "Références croisées (xrefs) : « qui appelle cette fonction ? » — priorité n°1.", bold: true },
      "Détection de fonctions et désassemblage hybride (balayage + descente récursive).",
      "Mesure d'entropie par section : détecteur immédiat d'empaquetage.",
      "Détection des exécutables .NET (avertir au lieu de désassembler du CIL).",
      "Empreintes et IOC : SHA-256, imphash, export des indicateurs.",
      "Mode rapport (triage de masse) ; ARM64 et Mach-O ; règles YARA.",
    ], 7.08, 2.82, 5.3, 3.9, { size: 12.5, gap: 8 });

    s.addNotes(
`⏱ 12:20 – 13:35
Trois natures de limites — c'est la distinction à faire valoir. Fondamentales : aucun outil ne les lève ; insister sur « pas de code source depuis un .exe », question fréquente, réponse nette. De périmètre : levables ; .NET est le cas le plus gênant car il produit un désassemblage trompeur.
Perspectives : par priorité. Les xrefs et la détection de fonctions d'abord — ce sont les fondations des analyses avancées. Formuler : « ce que la démo a fait à la main, je veux l'automatiser ».`);
  }

  // =====================================================================
  // 15. CONCLUSION
  // =====================================================================
  {
    const s = pres.addSlide();
    header(s, "Partie 10 · Conclusion", "Conclusion");
    footer(s, 15);

    const pts = [
      ["Un outil de triage réel", "Sept panneaux, deux formats, plusieurs fichiers par session, tolérance aux fichiers malformés, tests automatisés, exécutable unique."],
      ["Aucun panneau ne suffit seul", "L'URL cachée du dropper s'est trouvée en croisant chaînes, symboles et désassemblage : le raisonnement de rétro-ingénierie en miniature."],
      ["Le statique montre la capacité, pas le comportement", "L'outil dit ce qu'il ne voit pas. Il ne remplace ni Ghidra ni l'analyse dynamique — il décide s'il faut les lancer."],
    ];
    pts.forEach((p, i) => {
      const y = 1.95 + i * 1.18;
      s.addText(String(i + 1), { x: 0.7, y, w: 0.55, h: 0.55, fontFace: TITLE, fontSize: 24, bold: true, color: C.accent, isTextBox: true, margin: 0 });
      body(s, p[0], 1.35, y, 11.3, 0.4, { size: 17, bold: true });
      body(s, p[1], 1.35, y + 0.42, 11.3, 0.7, { size: 13.5, color: C.muted });
    });

    body(s, "Sur le plan personnel, ce stage a été une introduction complète aux fondements de la rétro-ingénierie et à la programmation système en Rust.",
      0.7, 5.6, 11.9, 0.5, { size: 13, italic: true });

    s.addText("Merci de votre attention.", { x: 0.7, y: 6.3, w: 8, h: 0.5, fontFace: TITLE, fontSize: 22, bold: true, color: C.accent, isTextBox: true, margin: 0 });
    body(s, "Je répondrai volontiers à vos questions.", 0.7, 6.8, 8, 0.3, { size: 13, color: C.muted });

    s.addNotes(
`⏱ 13:35 – 15:00
Trois phrases de bilan, puis merci. Ne pas rouvrir de sujet.
Questions probables et réponses courtes :
– « Pourquoi pas de décompilation ? » → impossible de retrouver la source ; hors périmètre ; Ghidra le fait, binspect décide s'il faut lancer Ghidra.
– « Et les binaires packés ? » → l'outil montre une pauvreté suspecte ; l'entropie (perspective) la détectera directement ; le dynamique reste nécessaire.
– « Pourquoi Rust ? » → sûreté mémoire face à des entrées hostiles + exécutable unique.
– « Balayage linéaire vs descente récursive ? » → exhaustif mais décode parfois des données ; l'autre rate les sauts indirects ; les outils pro combinent les deux.`);
  }

  await pres.writeFile({ fileName: "binspect_soutenance.pptx" });
  console.log("written");
})().catch((e) => { console.error(e); process.exit(1); });
