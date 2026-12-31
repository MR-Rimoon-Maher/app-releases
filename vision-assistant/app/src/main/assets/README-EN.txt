Vision Assistant - Android app, version 1.7.7
=============================================

What it is
It takes a picture of the screen when you ask, describes what is on it out loud, and never saves the picture on the device.

The result: two fields
- "The text in the picture": every piece of text written inside the picture, exactly as it is, line by line.
- "The description of the picture": the scene, the people, the objects, the colors, the shapes, and where the text sits if there is any.
Under them, two buttons only:
- OK: copies both to the clipboard, the text first and then the description, and says "The text and the description are copied."
- Cancel: closes and takes you back to the app you were in.
When the picture has no text at all, the text field says "There is no text in the picture" and that is spoken, so the field is never silent.
Each field is read on its own, Tab moves between them, and every button has a description for the screen reader.

The main screen
- The accessibility service status and the button that enables it.
- The current service and the privacy line.
- The More button at the top, holding Settings, Help and Check for updates.
- The developer line with the projects page, WhatsApp and About buttons.

Settings
- Text size: Bigger text, Smaller text and Normal text size, which puts it back exactly, and the size is saved after you close the app.
- Service: a ready free service with no key, or your own Google key.
- How it runs: floating button, double-press of volume-down, notification, or the Describe screen tile in quick settings.
- Dark mode, speech speed, switch language, check for updates, feedback.

Help
One screen with what the app does, the shortcuts, how to report a problem, and the developer WhatsApp number +201228114668.

Install
1. Open VisionAssistant-1.7.7.apk and allow installing from unknown sources if it asks.
2. Open the app and choose the service and how it runs on the first run.
3. Press the button that enables the accessibility service, turn on Vision Assistant and approve.

The file and the fingerprint
The file's SHA-256 and its size are in the published manifest vision-assistant.json, and the app checks the fingerprint before it installs any update.

Notes
- Updates arrive from inside the app; a mismatch deletes the file and installs nothing.
- Secure screens such as banking apps are blocked from screenshots by Android itself.
- The picture is sent to the service to be described and is not stored on your device or by the service.
