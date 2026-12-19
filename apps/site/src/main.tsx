import './zod-config.js';
import './theme.css';
import { createRoot } from 'react-dom/client';
import { initializeDensity } from './appearance.js';
import { App } from './App.js';
import { takeSigninToken } from './navigation.js';
initializeDensity();
const cloudflareAccess = !!document.head.querySelector(
  'meta[name="panoptes-auth"][content="cloudflare-access"]'
);
const token = takeSigninToken(cloudflareAccess);
const root = document.getElementById('root');
if (!root) throw new Error('Missing application container');
createRoot(root).render(<App token={token} cloudflareAccess={cloudflareAccess} />);
