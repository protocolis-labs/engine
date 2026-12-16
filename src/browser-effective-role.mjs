// Deterministic explicit-role fallback shared by DOM and protocol root closure.
// Abstract ARIA roles are intentionally unsupported. The first supported
// concrete role wins, including roles irrelevant to closure (button, none,
// presentation); a later landmark token must never override that first role.
// Self-contained so the same definition can travel inside an isolated reader.
export function effectiveRole(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 4096) return null;
  const supported = ' alert alertdialog application article banner blockquote button caption cell checkbox code columnheader combobox complementary contentinfo definition deletion dialog directory document emphasis feed figure form generic grid gridcell group heading img insertion link list listbox listitem log main marquee math menu menubar menuitem menuitemcheckbox menuitemradio meter navigation none note option paragraph presentation progressbar radio radiogroup region row rowgroup rowheader scrollbar search searchbox separator slider spinbutton status strong subscript superscript switch tab table tablist tabpanel term textbox time timer toolbar tooltip tree treegrid treeitem graphics-document graphics-object graphics-symbol doc-abstract doc-acknowledgments doc-afterword doc-appendix doc-backlink doc-biblioentry doc-bibliography doc-biblioref doc-chapter doc-colophon doc-conclusion doc-cover doc-credit doc-credits doc-dedication doc-endnote doc-endnotes doc-epigraph doc-epilogue doc-errata doc-example doc-footnote doc-foreword doc-glossary doc-glossref doc-index doc-introduction doc-noteref doc-notice doc-pagebreak doc-pagelist doc-part doc-preface doc-prologue doc-pullquote doc-qna doc-subtitle doc-tip doc-toc ';
  for (const token of value.toLowerCase().split(/\s+/u)) {
    if (token && supported.includes(` ${token} `)) return token;
  }
  return null;
}

// These classifiers accept the already-resolved role, so both readers use
// exactly the same native-element and effective-role neighbourhood rules.
export function isRootClosureSemanticRegion(nodeName, role) {
  return ['MAIN', 'ARTICLE', 'SECTION', 'NAV', 'ASIDE', 'FORM', 'DIALOG', 'BODY'].includes(nodeName?.toUpperCase())
    || ['main', 'region', 'article', 'navigation', 'complementary', 'form', 'dialog', 'tabpanel'].includes(role);
}
export function isRootClosureLandmark(nodeName, role) {
  return ['HEADER', 'FOOTER'].includes(nodeName?.toUpperCase()) || ['banner', 'contentinfo'].includes(role);
}
