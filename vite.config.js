import { defineConfig } from 'vite';
import tailwindcss from '@tailwindcss/vite';

// `npm run dev` builds once (predev) before starting the watcher beside the
// server, which needs the manifest to start. The watcher must not empty the
// folder again, or it deletes that manifest out from under the server.
const watching = process.argv.includes('--watch');

// Vite is used purely as an asset pipeline here: Express owns the HTTP layer and
// renders EJS, Vite just compiles Tailwind + client JS into public/dist and
// writes a manifest that src/assets.js reads to resolve hashed filenames.
export default defineConfig({
  plugins: [tailwindcss()],
  // Express serves public/dist at /dist, so URLs inside the bundle (the fonts
  // the CSS references) need that prefix too.
  base: '/dist/',
  // Without this, Vite would treat ./public as its static dir and copy it into
  // its own output directory (public/dist) on every build.
  publicDir: false,
  build: {
    outDir: 'public/dist',
    emptyOutDir: !watching,
    manifest: true,
    rolldownOptions: {
      input: 'src/client/main.js'
    }
  }
});
