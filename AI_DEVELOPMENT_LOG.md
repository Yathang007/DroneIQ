# DroneIQ - AI Development Log

## Session 01 - Architecture and Foundation

Date: 21 December 2026

### Objective

Design a context-aware drone security analyst agent
that processes video observations and drone telemetry.

### AI Tool Used

ChatGPT

### Initial Direction

Build an exceptional but explainable prototype that
can be deployed using free cloud resources.

### Design Decisions

1. Separate perception, memory, security and storage.
2. Use Python dataclasses for consistent data contracts.
3. Use JSON-based scenarios for reproducible testing.
4. Use generator-based frame processing.
5. Use SQLite for structured frame indexing.
6. Prioritize simulation before real video integration.

### Alternatives Considered

- Training a custom object detection model.
- Using a vector database for structured observations.
- Loading all video frames into memory.
- Using complex agent orchestration frameworks.

These were deferred to reduce complexity and
deployment resource requirements.

### AI Contribution

ChatGPT proposed the modular architecture and generated
the initial configuration, data models and simulator.

### Verification

Pending local simulator execution and scenario tests.

### Known Limitations

Simulated object identities and attributes are supplied
by synthetic scenario data, not inferred from images.



## Session 02 - Perception and Frame Indexing

### Objective

Convert simulated video descriptions into structured
observations and create searchable mission memory.

### AI Contribution

ChatGPT generated the initial perception engine,
SQLite schema, indexing functions and automated tests.

### Engineering Decisions

1. Use a unified observation format for simulated
   and future real-video inputs.

2. Use SQLite instead of vector search because
   timestamp filtering, object counting and exact
   attribute queries are primary requirements.

3. Use composite mission and frame identifiers
   to isolate independent simulations.

4. Use database transactions to keep frame,
   telemetry and observation records consistent.

5. Prevent duplicate frame records when a frame
   is processed more than once.

6. Use in-memory databases for isolated tests.

### Verification

Pending local execution of 11 automated database tests.

### Limitations

The perception engine currently parses structured
synthetic descriptions. It does not perform visual
object recognition.

SQLite is suitable for the prototype, but a distributed
storage architecture may be needed for multiple drones
and high-frequency video streams.



## Session 03 - Temporal Reasoning and Security

### Objective

Develop a stateful security agent that reasons
across multiple observations instead of treating
every video frame independently.

### AI Contribution

ChatGPT generated the initial temporal memory
engine, security rules, risk scoring logic,
incident lifecycle management and automated tests.

### Engineering Decisions

1. Maintain object identity across frames.
2. Count entry and exit transitions rather than
   individual detections.
3. Calculate dwell duration using timestamps.
4. Reset dwell duration after visibility gaps.
5. Deduplicate repeated security notifications.
6. Attach evidence frame IDs to every incident.
7. Separate deterministic security decisions
   from future LLM-based reasoning.
8. Recommend human verification instead of
   autonomously controlling the drone.

### Innovation

Context-aware temporal memory combined with
explainable incident lifecycle management.

### Alternatives Considered

- Independent frame classification.
- Generating an alert for every violating frame.
- Using an LLM for every security decision.

These alternatives were deferred to improve
predictability, efficiency and explainability.

### Verification

Pending execution of temporal memory and
security tests.

### Known Limitations

Object identities are supplied by simulation.

Risk scores are configurable heuristics, not
calibrated probabilities of danger.

Telemetry gaps are detected when the next
frame arrives. A production system would need
an independent heartbeat watchdog.

Cleared conditions do not prove that a
security incident has been resolved by a human.


## Session 05 - Hybrid Agentic AI Integration

### Objective

Upgrade the rule-based conversational analyst into
an LLM-powered agent with autonomous tool selection.

### Model and Tools

- Gemini 3.5 Flash Lite
- Google Gen AI SDK 3.12.0
- Native function calling
- Six controlled read-only mission tools
- SQLite evidence retrieval

### Engineering Decisions

The LLM handles natural-language interpretation,
tool selection and conversational reasoning.

Deterministic rules remain responsible for security
and safety decisions to ensure predictable operation.

Offline fallback protects the core application from
API outages and quota exhaustion.

### Verified Experimental Results

Questions tested: 3
Successful LLM answers: 3
Successful tool calls: 6
Failed tool calls: 0
API requests: 6
Offline fallbacks: 0

Response latency:
- Complex activity reasoning: 42.72 seconds
- Contextual follow-up: 7.56 seconds
- Mission summary: 6.72 seconds

Mean response latency: 19.00 seconds
Median response latency: 7.56 seconds

### Observations

The model selected different tools depending on
the question and successfully retrieved historical
object observations and security incidents.

### Limitations

The first response exhibited high latency.
The exact cause requires further investigation.

The experiment used only three questions and
synthetic surveillance data.

LLM-generated answers require factual verification.
Free API quotas and cloud availability are external
dependencies.

### Next Steps

Integrate the hybrid agent into the dashboard,
evaluate additional questions, test failure handling
and complete cloud deployment.