# TOM AI — AI Core setup

## Current architecture
- Flask + PostgreSQL task workspace.
- JARVIS-inspired responsive command-center UI.
- Browser voice input is optional and depends on Chrome/SpeechRecognition support.
- Local commands work without an LLM.
- Optional Gemini AI Core uses a server-side `GEMINI_API_KEY`; the key is never sent to the browser.
- Role modes: JARVIS, Marketing Manager, Creative Director, Graphic Designer, Content Creator, Event Planner, Data Analyst. These are role prompts routed to one model, not seven independently hosted agents.

## Enable Gemini AI Core (owner action required)
1. Open Google AI Studio: https://aistudio.google.com/apikey
2. Check whether your Google account/project is eligible for the Gemini API Free Tier and review the current model quota and data terms.
3. Create an API key only if you accept the provider's terms. Do not paste the key into chat, GitHub, or the browser.
4. Open the Render service Environment page: https://dashboard.render.com/web/srv-dchausm1egvs73dmqafg
5. Add environment variable `GEMINI_API_KEY` with the key value. Optionally set `GEMINI_MODEL`; default is `gemini-3.8-flash`.
6. Save changes and let Render deploy/restart the service. Check the AI Core status inside TOM AI.

## Privacy and cost
- No Gmail, Google Drive, Calendar, contacts, photos, location, or personal-account connector is enabled.
- When Gemini is enabled, text sent in the AI conversation and a short recent transcript are sent to Google for inference. Do not submit passwords, OTPs, customer personal data, confidential documents, or other sensitive information.
- Google's Free Tier is limited, eligibility and quotas vary by project/model, and free-tier data terms differ from paid services. Verify current terms and quotas in AI Studio before using it with business-confidential material.
- The app does not configure billing or upgrade a project. Do not enable paid billing unless the owner explicitly chooses to.
- Render outbound IP geolocation can sometimes cause provider region errors even if the user's country is supported. If Gemini returns a location error, do not bypass regional controls; review Google's supported regions and provider guidance.

## Safety model
TOM AI may draft, analyze, summarize, and plan. Publishing, sending, purchases, bookings, spending, access changes, deletion, and connecting personal accounts require explicit owner approval.
