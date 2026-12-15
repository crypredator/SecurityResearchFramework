# R4d - local manual rating window integration

Scope: expose the R4c human rating editor in the main SRF GUI through
a separate Manual Report Ratings button. The editor must remain independent
of capture import, controller state, analysis, verification and publication.
No evidence or labels are auto-populated from the current research session.

Use a child Toplevel, not another Tk root or nested mainloop. At most one
live child per Application; repeated opens lift the current child, retaining
its draft. Closing the child does not close the parent. Reopening a closed
child creates a blank form. Switching the main application view must not
destroy the child. Closing the parent while a child exists requires the
same explicit discard confirmation before any controller shutdown. Decline
leaves parent and child alive. Retain the R4c explicit local save/open
contract and limitations. No automatic file operations or inference.

Acceptance: real Tk tests using a synthetic blank application, launch
button, singleton reuse, navigation retention, child close/reopen,
parent close decline/acceptance. Existing focused R2-R4 checks and
static checks. No target access or automatic finding decisions.
No independent report quality claim or visual/native-dialog acceptance.
