export type SignalType = 'logs' | 'spans' | 'metrics' | 'signals' | 'findings' | 'stories' | 'audit';

export const SIEMBOX_LOGO_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" fill="none" aria-hidden="true">
  <rect width="32" height="32" rx="6" fill="#080A0F" stroke="#38BDF8" stroke-width="2"/>
  <path d="M8 21L13 13L18 18L24 10" stroke="#38BDF8" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/>
  <circle cx="24" cy="10" r="2.5" fill="#F43F5E"/>
</svg>`;

export const ONTOLOGY_LAYERS = [
  'Signals',
  'Findings',
  'Stories',
  'Entity Graph',
  'Audit & Governance',
] as const;

export type OntologyLayer = (typeof ONTOLOGY_LAYERS)[number];

export const ONTOLOGY_DOMAINS = [
  'runtime',
  'code',
  'cloud',
  'edge',
  'identity',
  'ai',
] as const;

export type OntologyDomain = (typeof ONTOLOGY_DOMAINS)[number];
