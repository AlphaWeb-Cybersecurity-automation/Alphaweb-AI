# AlphaWeb: current state

Snapshot of where the project stands. Last updated 2026-11-13. Stack and design are in `engineering.md`; the change history is in `flags.md`. Update this file whenever the state changes.

## What it is

A platform that takes a plain-language security task, lets an LLM-assisted orchestrator choose and chain containerised tools (nmap, nikto, httpx and so on), and turns the output into findings and reports. It also analyses uploaded code. The research angle: a reproducible benchmark for LLM tool orchestration in security testing, plus an authorization-gated agent, with the result that constrained decoding matters more than model size, which matters more than a cybersecurity finetune.

## Running right now (dev machine)

- Machine: Windows 11, NVIDIA RTX 5060 Laptop GPU (8 GB), 15.4 GB RAM. A separate local Postgres already owns port 5432.
- Project Postgres: Docker container `backend-db-1` on **port 5544** (set by `POSTGRES_PORT=5544` in `backend/.env`).
- Backend: uvicorn on port 8000. `/health` reports database, docker and the model layer healthy. The Layer-1 router (`gemma`) reports false because Ollama has no `qwen2.5:1.5b`; tool selection then falls back to keywords. Fix with `ollama pull qwen2.5:1.5b`, or set `GEMMA_ENABLED=false`.
- Frontend: Vite dev server on port 5173; its `/api` proxy reaches the backend.
- Layer-2 model: `unsloth/mistral-7b-instruct-v0.3-bnb-4bit`, chosen automatically by the cookbook, served by `hf_server.py` from `.venv-hf` (about 3 to 4 GB of VRAM). Starts on first use, not at backend startup.
- Other models on disk: base `unsloth/mistral-7b-v0.3-bnb-4bit` (ignored by the cookbook, it is not instruction-tuned) and Ollama's `llama3.2:3b` (unusable until llama-server is installed).

## How to run it

1. Database (once): from `backend/`, run `docker compose -f docker-compose.postgres.yml up -d` with `POSTGRES_HOST_PORT=5544`.
2. Backend: from `backend/`, run `..\.venv\Scripts\python -m uvicorn app:app --port 8000`. First start downloads the small semantic-routing model.
3. Frontend: from the project root, run `npm run dev`, then open http://localhost:5173.
4. Tool images: all 33 are built (`backend/docker-compose.tools.yml`). Rebuild one with `docker compose -f docker-compose.tools.yml build <tool>` from `backend/`.
5. Tier-2 (active) tools are refused until you verify the target domain (see `engineering.md` section 5). For lab testing on targets you do not own, set `OWNERSHIP_ENFORCEMENT=off` in `backend/.env`.
6. Cookbook: the Cookbook page in the app (chip icon in the left bar), `python -m services.system_profiler` from `backend/`, or `GET /api/system`. Domain verification: the Domains page (globe icon).

## What works, with the evidence

| Area | State | Evidence |
|---|---|---|
| Backend, database, migrations | Works | Starts on a fresh DB; legacy upgrade path tested |
| 33-tool catalog consistent (allow-list, DB seed, tiers, model tool list, specs, default args) | Works | Import-time check; a script compared all six lists; `GET /tools` returns 33 |
| Tool images | All 33 build | 25 original (8 Dockerfiles fixed) plus gau, dnsrecon, osv-scanner, dnsx, naabu, katana, tlsx, wafw00f |
| New tools run through the backend | Works for 6 of 7 tried | dnsx, dnsrecon, katana, wafw00f ran via `POST /execute`; tlsx and naabu needed argument fixes (re-tested in the container); gau works on normal domains (example.com is too large for Wayback to answer) |
| Chain rules for the new tools | Works | Each tool's parsed output produced the expected next tool (naabu to nmap, katana to nuclei, gau to katana, tlsx to testssl, wafw00f to nuclei, dnsx to httpx) |
| Masscan chain bug | Fixed | masscan output now chains to nmap |
| Ownership gate | Works | 35 checks against real Postgres; negative DNS/HTTP paths tested, no positive check against a real domain |
| Schema-constrained decoding (Hugging Face backend) | Works | Fake-tool test; 0% invalid output on the 52-request benchmark |
| Cookbook backend and page | Works | `/api/system` and download endpoints; page shows hardware, runtimes, model table, download buttons; seen in the browser |
| Domains page | Built | Request token, switch method, check, revoke; backed by the tested ownership endpoints; not clicked through end to end |
| Frontend restyle | Mostly done | Single blue palette from `#1d2d44`, no glows or flicker, sans font in chrome (mono kept for commands, logs, code); Project/Region removed; reviewed by eye on the Cookbook and agent panel only |

## Benchmark results

A five-run comparison on the **instruct** Mistral 7B (constrained versus JSON-mode-only) was started on 2026-11-13; results go to `eval/results/` (git-ignored). Earlier single runs on the base Mistral: constrained 51.9% accuracy with 0% invalid output, JSON-mode-only 11.5% with 80.8% invalid, keyword baseline 59.6%. Labels are an unreviewed draft (every record `verified: false`) and do not yet cover the eight new tools.

## Not verified yet

- The llama.cpp (GGUF) path: no `llama-server` binary is installed here.
- `POST /api/scan` end to end with the model in the loop.
- A positive DNS TXT or HTTP ownership check against a domain you control.
- The Domains page click-through, and the restyle on the terminal, execution and file-analyzer panels.
- Tier-2 tool runs with `OWNERSHIP_ENFORCEMENT=on`: it is currently `off` in `backend/.env`.

## Known issues

- Ownership is not re-checked over time.
- Tool arguments are not scanned for extra hosts; the gate only looks at the target field.
- DNS rebinding between the safety check and the verification fetch is not fully closed.
- The Qwen Hugging Face catalog entry (needs 8 GB) is skipped on this GPU; its memory figure is an estimate.
- `lm-format-enforcer` quirks are worked around in `hf_server.py`.
- Switching models after a download needs a backend restart.

## Decisions and open questions

- Postgres is not required for a purely local setup; SQLite would be simpler but needs the Postgres-only user and migration statements reworked. Not decided.
- Ollama as a model backend (plan item A2) is not built.
- Shodan and Censys were left out on purpose (need a key; not core to the chain).
- Remaining benchmark work: target lab (D2), label review, labels for the new tools.

## Git state

Nothing from this work is committed. The last commit is the merge of PR #2. All changes are in the working tree. Planning documents were moved into `context/` and `context/build/`.
