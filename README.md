# Steve’s Tools

Reusable tools and skills for Android handsets, emulators, and build workflows.

## Screen observer

The screen observer samples an explicitly selected Android device, filters
duplicate frames locally, and sends timestamped state changes to the assigned
Hands operator. The operator retains input control. The observer and Ensemble
skill will be integrated here after handset and emulator acceptance.

## Changes

Use one branch per change and open a pull request against `main`. Include
the affected devices, the exact revision tested, and a concise test result.
For Hands soak runs, note the goals completed, where the observer saved time,
missed or stale events, and any changes that improved the next run.

Keep real screenshots, phone identifiers, personal data, credentials, and
local deployment settings out of this repository. Use generated fixtures and
redacted measurements for public regression evidence.
