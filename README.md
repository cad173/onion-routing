# Onion Routing Lab

I built a small, Tor-inspired relay network to see how much time comes from forwarding through extra relays and how much comes from encrypting the same route. The Python client can send text or fetch HTTP fixtures directly or through up to three relays. The benchmark measures round-trip time and application goodput.

## How it works

The full route is `client → relay1 → relay2 → relay3 → destination`. The destination runs a text echo service and an HTTP fixture server. For encrypted requests, the client wraps the message in one AES-256-GCM layer per relay. Each relay opens its own layer and forwards the remaining request. On the way back, each relay adds a response layer, which the client removes. The lab uses fixed routes and keys configured ahead of time.

| Relay hops | Route | Plaintext | Encrypted |
| --- | --- | --- | --- |
| 0 | Direct to destination | `C0` | — |
| 1 | Exit | `C1` | `C4` |
| 2 | Entry → Exit | `C2` | `C5` |
| 3 | Entry → Middle → Exit | `C3` | `C6` |

## Run the demo locally

The project was tested with Python 3.12. From the project directory, create a virtual environment and install the dependencies.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

For a fresh setup, generate the keys once. The script writes a client key file and three relay key files under `~/.onion-routing/keys`. If that directory already contains your lab keys, use the existing files.

```sh
.venv/bin/python generate_keys.py
```

From the project directory, run each line in a separate terminal tab. Leave all five services running. The commands use [the loopback configuration](config/local.json).

```sh
.venv/bin/python server.py
.venv/bin/python -m http.server 8080 --bind 127.0.0.1 --directory fixtures
.venv/bin/python relay.py relay1 --keys ~/.onion-routing/keys/relay1.json
.venv/bin/python relay.py relay2 --keys ~/.onion-routing/keys/relay2.json
.venv/bin/python relay.py relay3 --keys ~/.onion-routing/keys/relay3.json
```

In a sixth tab, run a direct text echo, a three-hop plaintext text echo, and an encrypted three-hop HTTP request.

```sh
.venv/bin/python client.py C0
.venv/bin/python client.py C3
.venv/bin/python client.py C6 --http
```

Expect three `PASS` lines from each text command and four from the HTTP command. The HTTP demo fetches an HTML page and the 1, 16, and 64 KiB fixtures. It checks the HTTP status, response size, and SHA-256 digest.

## Run on four VMs

The project benchmark ran from a Mac client against four Ubuntu VMs in Multipass. Three VMs hosted one relay each, and the fourth hosted both destination services.

1. Put a copy of the project on each VM. Run `multipass list` and replace the placeholders in [the VM configuration](config/vms.json) with your VM addresses. Use the destination VM's IP for both `text` and `http_get`. Use the same updated configuration on the Mac and all four VMs.
2. Install the Python dependencies in a virtual environment on each relay VM. Use the Mac to generate a single matching set of keys. Keep `client.json` on the Mac and copy each relay’s individual key file to its matching VM.
3. Run the relay commands from the local demo on their respective VMs and the text server on the destination VM. Add `--config config/vms.json` to each command. On the destination VM, replace `127.0.0.1` in the HTTP server's `--bind` argument with the address you set for `http_get`.
4. Run the demo commands on the Mac with `--config config/vms.json`.

## Benchmark

With the five services running, run the full benchmark from the client. For a loopback run, change the config path to `config/local.json`.

```sh
.venv/bin/python -m experiments.benchmark --config config/vms.json
```

A full run covers seven routing cases, two workloads, and three payload sizes. It runs three warm-ups and 20 measured requests per combination, for 840 measured requests. Add `--traffic text --size-kib 1` for a shorter run. Use `--seed` to change the trial order or `--lab-metadata` to attach a JSON file with host and VM details.

Each run writes `benchmark.csv`, `warmups.csv`, and `metadata.json` to a timestamped directory under `results/`. Round-trip time measures from request construction through response verification. Goodput counts verified response bits per second. In the CSV, `response_bytes` is the verified body size and `wire_frame_bytes` counts application framing in both directions on the client connection. That field is blank for direct HTTP and failed trials. If a measured request fails, the benchmark still saves the results and exits with status 1.

### What I found

All 840 measured requests passed in the Multipass run. For 64 KiB text echo, the median round-trip time was **0.727 ms** direct, **3.861 ms** through three plaintext relays, and **4.105 ms** through three encrypted relays. Turning on encryption on the three-hop route added about **6%** to median round-trip time and reduced goodput from **130.1 to 123.2 Mbps**. In this VM setup, adding the three relays contributed more latency than encrypting the same route.
