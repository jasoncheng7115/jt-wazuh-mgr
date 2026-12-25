# Control tests

Every screen of the web console, and on it every button, field, list, link and fold, operated in a real
browser on Wazuh 4.x and 5.x. `journeys.js` one directory up tests whole tasks and may call page functions
directly; here a control only counts when a real mouse or keyboard event reached it.

    tests/e2e/controls.sh              all areas and the coverage report
    tests/e2e/controls.sh nodes        one area
    E2E_MAJORS=5 E2E_ONLY='upload' E2E_SHOTS=1 E2E_RESULTS=/some/dir tests/e2e/controls.sh nodes

Needs docker (the browser image) and the Python packages of the project (`PYTHONPATH=.vendor`). The console
runs against `../mock_api.py`; nothing reaches a real manager.

## Files

- `areas/<area>.js` exports `async function (h)`: the tests of one area. `h` is the `Harness` of `harness.js`.
- `../mock_ext/<area>.py` is loaded for that area when it exists: `install(mock, web_ui)` adds answers the
  common mock server lacks.
- `recorder.js` runs in the page and notes which controls were shown and which were operated.
- `coverage.py` finds the controls in the source, compares, and reports every control no test showed, every
  control shown but not operated in a version, and every dialog never left by Close or Cancel.
- `bound.json` names the controls a script binds with `addEventListener`; `exceptions.json` lists the few
  controls a browser test cannot operate, each with the reason, and the known bindings. A new binding fails
  the report until it is entered.

## Rules for a test

- Operate the control through `h.click`, `h.fill`, `h.select`, `h.tick`, `h.press`. `h.eval` is for reading
  the page and for preparing a state, never in place of an operation.
- Check the result, not only the click: what was sent (`const q = await h.clickApi(target, /POST \/api\/x/)`,
  then `q.json`), and what the page shows afterwards.
- For each field: a good value, an empty one, a wrong one (`h.allowFailure(path, 400)` when the server is
  meant to refuse), and text such as `<b>x</b>'"&` wherever a value is shown again.
- For each action that changes something: also the refusal (Cancel, or the error answer of the server).
- An error answer must never appear as a success notice.
- A script error, an unexpected answer of 400 or above, and an exception in the server fail the run.
- When a test finds a defect, the product is repaired, not the test loosened.
