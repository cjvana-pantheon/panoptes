// Turns off zod's compiled parsers before any schema is built. Their support check calls
// `new Function`, which the site's policy (no 'unsafe-eval') reports as a violation on every page
// load. main.tsx imports this module first, so it runs before the modules that define schemas.

import { z } from 'zod';

z.config({ jitless: true });
