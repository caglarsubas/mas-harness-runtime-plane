# The gateway of the working path (Go 1.26, standard library only)

A signed-in person opens a session, asks one question, and reads one answer with its source. Without the right, the
question is refused and never leaves the gateway.

| Folder | What it is |
|---|---|
| `gateway/` | the program: sessions, questions, the stream of events |
| `test-signin/` | a sign-in service **for tests only**: invented people, no password |
| `internal/identity` | the check of a person's token against the registry of issuers |
| `internal/gateway` | the routes, the call to policy-decision, the call to orchestration-api |
| `internal/record` | the record of each question: one file on the disk |
| `internal/testsignin`, `internal/program`, `internal/strict` | sign-in service, start and stop, strict JSON |
| `internal/testnet`, `internal/testcerts`, `internal/testfolder` | for tests alone: connections in memory, a CA, a settings folder |
| `porttests` | the tests that need a real port |

Routes, all under `/experience/v1/sessions`: `POST` (open), `GET /{id}`, `DELETE /{id}` (sign-out), `POST /{id}/tasks` (ask), `GET /{id}/events`
(server-sent events), `GET /{id}/tasks/{taskId}/passages` (the words of an answer's sources). Health is on a
port of its own, without TLS: `GET /health/live` and `GET /health/ready`, one closed word each.

Tests: `go vet ./... && go test -race ./...`. They open no port and no network: servers and callers meet in memory. What only a
real port can show, the running program itself, is in `porttests`: `go test -tags ports ./porttests` (127.0.0.1 alone). Both need
the Go toolchain alone, no other module.

Start: each program reads `settings.json` in the folder `PLANEON_SETTINGS_DIR`; a missing or unknown member ends it with
code 64. The gateway listens at `listenAddress` (default 127.0.0.1) on `callPort` and `healthPort`. With `tlsCertificateFile` and
`tlsKeyFile` calls come in over TLS 1.3 alone; without them it starts on 127.0.0.1 alone. It calls `https://NAME:PORT` and believes
the one CA in `trustedCaFile`; for the sign-in service the CAs in `signInCaFile`, there also TLS 1.2. Plain http goes to 127.0.0.1
alone. Paths of files count from the settings folder. The certificate, its key and the CAs are read once, at the start.
A CA's file holds certificates alone, no words before or between them. A file with a secret or a key may be read by its owner and
its group and written by its owner alone (0400, 0440, 0600, 0640); if anybody else may do anything with it, or its group may write
or run it, the program does not start. A token between
our own services has 32 to 512 visible ASCII signs. The secret in `exchangeClientSecretFile` has 16 to 1,024: the customer's sign-in
service gives it out, so its length is not ours to choose.

## The record of each question

`recordFile` is a whole path, without a default. The gateway makes the file with 0600 and only ever adds to it. It refuses a link, a
file that is no plain file, and one that anybody but its owner may read or write. The folder has to exist. One JSON object a line:

| kind | when | outcome |
|---|---|---|
| `TAKEN` | the task service has taken the question; on the disk before the 202 | null |
| `ENDED` | the task's one end; on the disk before the answer goes out | `ANSWERED`, `NOT_ANSWERED`, `WITHHELD_AT_LAST_CHECK`; for a task without an ending its state: `FAILED`, `CANCELED`, `REJECTED`, `COMPLETED` |
| `REFUSED` | a no before a task was made (403, 409, 422); on the disk before the reply | `REFUSED`, with the reply's code as `reasonCode` |

A line names the organization, the person's short id, the session, the task, the sources by their place, and the correlation id. It
never holds the question, the answer, a passage or its digest, a token, a name or an address. No line: 400, 401, 404; 429, a no to
the pace; 503, for nobody said no (after one a task may exist all the same; the same key finds it, and then it is `TAKEN`).

If a line cannot be written, the person gets no answer. The reply is 503 `STORE_UNAVAILABLE`, and an answer that is ready goes out as
`ANSWERED` with `textExpired`, without text and sources. Its line
says `RECORD_NOT_WRITABLE`. Until the record can be written again, `/health/ready` says `not_ready` with `RECORD_NOT_WRITABLE`, and
each new question gets the 503 before any service is asked. The gateway tries again by itself every two seconds. Meanwhile it keeps
the lines it owes in memory, 4,096 at most. Lines beyond that are lost while it goes on, and if it ends with some, those are lost too;
the log says at the end how many. If the `TAKEN` of a question is lost so, the same key can still get the 202 once the record can be written again.
A write that stands still holds up what waits for it: until it returns, neither the 503 goes out nor the end of a question after
`answerLimitSeconds`. `/health/ready` says `not_ready` after five seconds of it.
A line can stand twice: if the write went through and only the way to the disk failed, or if a write broke off, lines that are
already in the file are written again. So an `ENDED` with sources can be followed by one with `RECORD_NOT_WRITABLE`: for a task the last line counts.
After a failed flush the gateway first flushes alone and writes the lines only if that works, so the file does not grow while each flush
fails. A flush that works every second time only slows the growth.

After a stop, a kill, a sign-out, or a session that ended by time, a question may have `TAKEN` and no `ENDED`: nobody here saw its end. A line that a kill cut in half stays;
the next start ends it with a line break and goes on. An answer whose time runs out during the write of its line has gone out without its text,
though the line names its sources.
The file is not turned over by its size. No line is deleted after a time. Nothing protects the file against somebody with the rights of this service.

`test-signin -make FOLDER` makes a key and the two public files once.

## What is provisional or missing

1. **The person is stated to orchestration-api, not proven** (`statePersonToTasks`): the gateway sends a caller key and the
   person's short id. The other way, a token made out for orchestration-api, is built and tested; it is off.
2. Sessions live in memory: a restart forgets them, and two gateways do not share them. The registry is read once, at the start:
   a signing key that is withdrawn or changed counts until a restart. **An installation serves one organization, with one sign-in
   service:** the gateway does not start with a registry that has more than one issuer. There is one `exchangeAddress`, and a
   person's token goes there alone. The registry has the form of the access-token contract, one file for all services. The gateway
   takes less than the contract in four points: one issuer; RS256 alone, so a registry with another algorithm or another kind of key is
   refused; a key's exponent of 4 bytes at most; and the issuer has to name an audience for `experience-gateway` and `policy-decision`,
   and for `orchestration-api` if the person is not stated to it. The start says which one is missing.
3. A token can be used again until it ends: its `jti` is not kept. A token that is bound or limited in a way this service does not
   check, by the claim `cnf` or `authorization_details`, is refused. A token that was exchanged for the next service stays in memory
   until the first exchange after its end, also after a sign-out; only the person's own access token finds it.
4. Still to come: mutual TLS (CON-MODEL-001). A caller is known by its key or token; no call here is mutually authenticated.
   `test-signin` speaks plain http on 127.0.0.1 alone, for good, and is never shipped.
5. A person has limits for sessions (4) and for openings in 24 hours (1,000, then 429). A session has limits for open tasks (8),
   streams (8) and questions (200, refused ones counted). A person asks 30 questions a minute at most, refused ones, repeats and
   wrong bodies counted, over all sessions (then 429). A body has 32,768 bytes at most. There is no limit of other requests per second.
   A person has four sessions at most. A fifth ends the one that was unused for longest, and that one is then not found (404). A
   session with an open task is ended for it only if nobody called it for two hours; an open stream alone is no call. If all four
   have an open task and were used since, the fifth gets 429.
   `callPort` takes 2,000 connections at a time, or a third of the files that the system gives the program if that is less; each
   open stream is one. Whoever comes then waits until one ends. One that says nothing ends after 5 seconds, one whose token is
   refused ends with the 401, and one of a signed-in person ends a minute after its last call. `healthPort` has places of its own: 64, or an
   eighth of the files; each ends with its answer, and a silent one after 5 seconds. On both ports a caller that announces a body and does
   not send it keeps its place longer, but 15 seconds after its request began at the latest. Whoever reaches `healthPort` can take all its
   places, and then the cluster's own checks get no answer: the cluster may restart the program, and all sessions are gone. So let the
   cluster's network rules open that port to the cluster's own checks and the console's page, nobody else.
6. `/health/ready` says that this program runs, is not stopping, and can write its record. It does not ask the other programs.
7. Stopping a task and giving feedback are not built (404). After a sign-out an open task goes on, and nobody reads it. No check of a question's or an answer's text is built.
8. The frame `answer.ended` names the source; the source's words are not in it. The page asks for them
   by the task; the knowledge service checks the person's permission at each call, and the gateway keeps no word. The person is
   stated there too, not proven. The gateway keeps the references of an answer as long as the session. A session that ended by time
   still gives the words for an hour, and words on their way at a sign-out still arrive; the permission was asked in both cases.
   `newerVersionAccepted` is not handed on; the knowledge service sends false for now.
9. A question is taken only after the frame `notice.delivered` has gone out on a stream (else 409 `NOTICE_NOT_DELIVERED`). "Gone out"
   means that all of it was handed to the system without an error. Nobody confirms that it was read. A question that comes while
   the notice is being written waits for it, a second at most.
10. A question has 1 to 2,000 characters, counted as Unicode code points as sent; nothing is trimmed. One with NUL or
    a lone surrogate is refused like one that is too long (400). No other sign is.
11. After an answer's end, and after a sign-out, the gateway writes nothing more of it; an answer that is just being written is cut
    off, and its stream breaks. What it wrote before can still stand in the system's buffers, and a slow page can read it from there. An answer's end also takes away all frames before it (410), so a
    later answer with a shorter time takes an earlier one with it. A stream ends with the person's token, but frames that already wait for
    a slow page still go out.
12. A question that has no end `answerLimitSeconds` after its 202 (default 330, an hour at most) ends in the gateway: `answer.ended` with
    `NOT_ANSWERED`, `END_NOT_READ_IN_TIME`, retryable and without an operation id, then `TASK_STATE_COMPLETED`, and `ENDED` in the record. It holds
    also when orchestration-api is away or has lost the task, and when the person's token has ended. The number has to be larger than
    the time that orchestration-api gives a task (300 seconds). The reason says only that no end could be read in time: an answer may
    stand in orchestration-api, or come there later. Nobody reads it then, the question gets no second end here, and the two
    programs' records can differ. While the program stops, a question can still be taken; one that comes in its last moment can, very
    rarely, end the program with a fault instead of an ordinary end.
13. policy-decision's answer counts only in its exact form and only if it was judged after the question was sent. Both programs
    must read the same clock; how far two machines may differ is not settled. A yes with an obligation is refused (503), for the
    gateway knows no obligation yet.
14. `test-signin` takes only an issuer and ways back on 127.0.0.1, and its access tokens have an id that begins with
    `for-tests-only.`. It answers under any host name.
15. Of failed connections, and of calls that broke off by a fault in the program, the log has a closed word and a count, once a
    minute at most: no address, and no place in the code. A refused token has a line with its reason, 60 a minute at most; the rest is a count.
