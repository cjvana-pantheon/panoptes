# Saved event views

Use **Events** to keep a search or a set of hunt filters for later. A view contains a name, filter fields and a time window. It stores no results. Loading a view fills the editable form. **Search** or **Run hunt** starts the query.

## Save and reuse filters

1. Under **Events**, choose **Event log** for searches or **Hunt** for grouped counts. Fill in the corresponding form. A hunt can also start from an [event question](event-questions.md).
2. Choose **Save search** or **Save hunt**, give the view a unique name and review the time window. You can keep the exact dates on the form or choose a rolling period. When a search has no dates, the dialog suggests the last 24 hours. Review the preview before saving.
3. Choose **Save privately**. Only your account can open a new view.
4. Open **Saved searches** or **Saved hunts**. Enter part of the name and choose **Find**, or use the page controls. Choose **Reset** to clear a name filter.
5. Open a view and check the preview. Choose **Load filters** to copy the fields into the form. Review or edit them, then choose **Search** or **Run hunt**. To keep changes, save them under a new name.

Fixed dates keep the same instants across time zones. The form displays local time. Rolling windows recalculate at load time and include the current minute. Hunts accept up to 92 days. If a clock change prevents the form from representing the exact dates, choose another range.

**Restore last search** and **Restore last hunt** return to the latest submitted search or successful hunt on this page. These buttons appear after a manual submission and become available when the draft changes. The recent filters stay in the open page and clear when you leave or reload.

## Manage access

Owners can rename or permanently delete their own views. Names must be unique within each owner's searches or hunts. Deleting a view removes its team access and leaves events intact.

An administrator who owns a view can choose **Share with team**, check the full name and filters, then confirm **Share read-only**. The team can see all saved filter values, including any actor IDs and addresses. Avoid sensitive labels. Other operators can load the filters or save a private copy. Only the owner can change the original.

Choose **Remove team access** and **Make private** to stop future access. Disabling the owner or removing their administrator role also withdraws sharing. Previously loaded filters and independent copies can remain with the people who opened them.

The application checks access and revision before loading or changing a saved view. If the view changed, choose **Refresh list** and reopen it. A failed save keeps your edits in the open dialog. If you are unsure whether a save succeeded, check your list before retrying.
