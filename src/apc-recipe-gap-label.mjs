// Presentation vocabulary; deliberately independent of the replay executor.
export const recipeGapLabel = kind => ({ agent_js: 'agent JS', unwitnessed: 'a step APC cannot check',
  find_sensitive: 'a find with your task words', page_literal: 'a step on personal page text' })[kind] ?? 'your step';
