# Manual incident response

Use **Response** to authorize one task and record what happened. The desk keeps an audit trail. It never changes an account, contacts another service or sends a message as part of a handoff.

## Propose work

1. Sign in as an administrator. Open **Response** and select **New proposal**.
2. Choose `manual-staging` or `manual-production`. These queues distinguish environments in the record.
3. Pick one task and enter one target ID. Add a case UUID if the work belongs to a case. Use identifiers that your operators can look up. Keep credentials, private correspondence and URLs out of the desk.
4. Write the reason and select **Save proposal**. If the task is already open for that target in the same queue, choose **View existing** to inspect it.

Members can read the queue and evidence. A service token cannot create or decide a handoff. In an open case, **Prepare response** starts a draft with the case ID filled in. You still choose the target and task and submit the proposal yourself.

## Decide

A proposal expires after 24 hours. Select **Review** and check the environment, target ID, task, requester, reason and case. **Reject** closes the proposal. **Approve once** authorizes the displayed task only. For production, type `manual-production` exactly.

Each decision covers one immutable proposal. If anything is wrong, reject it and create a corrected proposal. The proposing administrator may review their own work. A second reviewer is optional.

## Record the outcome

The approving administrator has ten minutes to complete the manual task and record the result. Select **Record outcome** and choose what you observed.

| Outcome   | When to use it                                     |
| --------- | -------------------------------------------------- |
| Done      | You completed the task and verified the result.    |
| No change | It was already resolved or no change was required. |
| Not found | You could not locate the target.                   |
| Refused   | The responsible party declined the task.           |
| Failed    | The task did not complete successfully.            |

Add a short evidence reference and submit. **Details** shows who approved the work and when the record closed. The timestamp records when the operator reported their observation. The desk has no independent confirmation of external work.

If a timer expires or you lose the response during submission, refresh and inspect the record before doing anything else. Check the original system for changes before proposing more work. An expired approval cannot be reused and expiration never reverses any action an operator already performed.
