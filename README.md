# NEET 2027 Multi-user Study Planner

A small multi-user web app. Each student registers with a username/password and has a separate server-side progress record in SQLite. Passwords are hashed with bcrypt; sessions are stored in SQLite and use HTTP-only cookies.

## Requirements
- Node.js 18+
- npm

## Run locally
1. Extract the ZIP.
2. Open a terminal in the project folder.
3. Install packages:
   ```bash
   npm install
   ```
4. Create `.env` from `.env.example`. Set `SESSION_SECRET` to a long random secret (32+ characters).
5. Start:
   ```bash
   SESSION_SECRET="use-a-long-random-secret-of-32-or-more-characters" npm start
   ```
6. Visit `http://localhost:3000`.

On Windows PowerShell, set the variable first:
```powershell
$env:SESSION_SECRET="use-a-long-random-secret-of-32-or-more-characters"
npm start
```

## Deploy for students
Deploy this Node app to a host that supports persistent disk. Set:
- `SESSION_SECRET` to a unique long random secret
- `NODE_ENV=production`
- `PORT` if the host requires it

Use HTTPS in production. Keep the `data/` directory on persistent storage; it contains the SQLite database. Do not use ephemeral storage or students may lose progress when the server restarts/redeploys. For multi-instance deployments, replace SQLite/session storage with a shared managed database and shared session store.

## Features
- Student registration/login/logout
- Separate student account and progress
- Server-side progress persistence
- Chapter priority lists, phase schedule, daily checklist, revision checklist, mock test tracker
- Password hashing, login rate limiting, HTTP-only SameSite cookies, session regeneration

## Important
- This is a starter app, not a hosted public website. It must be deployed to a server before students at different locations can use it.
- Use a real HTTPS domain for public use.
- The exam date of 2 May 2027 in the UI is a planning assumption, not an official confirmed date. Update it when NTA confirms the exam date.
- Chapter priority is an estimate for planning, not official chapter-wise weightage.
