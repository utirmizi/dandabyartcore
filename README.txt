DANDA BY ARTCORE - Netlify deploy (free)

Option A (easiest, no coding): GitHub
1. Create a free GitHub account, make a new repository, upload ALL files in this folder (keep the folder structure).
2. On Netlify: Add new project > Import an existing project > GitHub > pick the repo > Deploy.
   (Build settings are already in netlify.toml.)
3. Open your Netlify URL. Go to the HR tab, set the HR password, then add employees under Staff.

Option B: Netlify CLI
1. Install Node.js, then run:  npm i -g netlify-cli
2. In this folder run:  npm install   then   netlify login   then   netlify deploy --prod
   (choose "create & configure a new project", publish directory: public)

NOTE: Do NOT use plain drag-and-drop - it does not deploy the Functions that Danda needs.
