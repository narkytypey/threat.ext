# Contributing

Bug reports, questions and small fixes are welcome. For anything bigger, please open an issue first so we can agree on the approach.

## Before you open a pull request

There are no automated tests yet, so please check by hand:

1. Start the backend as described in the [README](README.md#run-it).
2. Reload the extension on `chrome://extensions`.
3. Open a page with an address from the mock list and check that it is marked.

Anything that comes from a web page has to be added with `textContent`, never `innerHTML`.

Keep each pull request to one change, and say in the description how you tested it.
