# Test: Safe Recovery across a restart, startup window, trusted updates (0.3.1)

Needs the new `cluckify-svc.exe` installed and Firefox locked with **Safe Recovery**.

1. **Clean restart.** Restart Windows normally. After logging in, open CLUCKIFY.
   Expected: no red "you had 1 lock" line; *Where does the traffic go?* shows
   `firefox.exe locked (enforced, 5 of 5 filters)`; the service page's last event says
   "re-applied automatically after a clean stop, N s after Windows started". Note N.
2. **Program started before the lock.** Put Firefox in Windows' startup folder (or start it the
   second you log in), restart. Expected if Firefox won the race: a line *"firefox.exe was already
   running when its lock came back … restart it"* and the route shows *"running since before the
   lock – restart it"*; CLUCKAUDIT's enforcement check fails with the restart hint. After closing
   and starting Firefox again, both go away. If Firefox did not win the race, say so – that is a
   result too.
3. **Crash keeps Safe semantics.** In an admin prompt: `taskkill /f /im cluckify-svc.exe`
   (the service restarts or start it from the Service page). Expected: the lock is NOT put back
   automatically – the dashboard shows the red line / Reapply, as before.
4. **Never green before enforcement.** At any point when a lock is remembered, ended or not fully
   enforced, the route must say so (*only remembered – NOT active*, *lock ended … NOT active*,
   *NOT enforced*), never *locked (enforced …)*.
5. **Trusted update.** Let Firefox update itself (Help → About Firefox). Expected: no red
   "PROGRAM FILE CHANGED"; the last event says "firefox.exe was updated – signed by Mozilla
   Corporation, the same as when it was locked – lock kept, identity updated". (A lock made
   before 0.3.1-rc.8 learns its signer during the next 30-second integrity check, while the file
   is unchanged.)
