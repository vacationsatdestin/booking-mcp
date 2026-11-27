# Vacations At Destin — Direct Booking (MCP server)

Book 27 Destin-area condos direct from your AI assistant — live availability and final prices.

This repository holds the source of the MCP server behind **Vacations At Destin — Direct Booking**
(`com.vacationsatdestin/booking` in the official MCP Registry). It runs as a Cloudflare Worker and
also powers Mr Destina, the chat assistant on [vacationsatdestin.com](https://www.vacationsatdestin.com).

- **Endpoint:** `https://proud-boat-e477.tufan-beyatli.workers.dev/mcp`
- **Setup guide:** https://www.vacationsatdestin.com/book-with-your-ai-assistant-574069030
- **Privacy policy:** https://www.vacationsatdestin.com/privacy-policy-574069042

## Tools

| Tool | What it does |
| --- | --- |
| `search_stays` | Search the 27 condos by dates, party size, bedrooms and resort |
| `get_property` | Full details of one condo |
| `check_availability` | Live availability and the exact final total for one condo and dates |
| `request_booking` | Send a booking request to the owner (no payment is taken) |
| `booking_status` | Check the status of a booking request |

## How booking works

Availability and prices come live from the owner's booking system (OwnerRez), and every total is
the final direct-booking total — rent, fees and taxes, with the automatic 10% direct-booking
discount already applied. A booking request never charges the guest and never confirms the stay:
the owner reviews it and emails the guest to confirm and arrange payment directly.

## Files

- `worker.js` — the Worker source (website chat assistant + `/mcp` endpoint). All credentials are
  held as encrypted Cloudflare secrets; none are in this repository.
- `server.json` — the MCP Registry manifest.
