//! Protocol client: request framing, response matching, cancellation and stall detection.
//!
//! The client is generic over the worker's stdout (`R: BufRead`, moved into a reader
//! thread) and stdin (`W: Write`), so it runs the same against a child process and against
//! in-memory pipes in tests.
//!
//! Fail closed: a malformed line, an oversize line, an unexpected id or an event that
//! breaks the contract marks the client [`ClientState::Broken`] and the call returns
//! `INTERNAL`. A broken, unresponsive or exited worker accepts no further requests.

use std::io::{self, BufRead, Write};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::thread;
use std::time::{Duration, Instant};

use lockwell_core::{CancelToken, ErrorCode, LwError, LwResult};
use serde::de::DeserializeOwned;

use crate::protocol::{self, Event, EventLine, Incoming, MAX_LINE_BYTES, Request, RequestOp};

/// Timing rules for one client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientTimings {
    /// How often the client wakes up to check the cancel token and the inactivity clock.
    pub poll_interval: Duration,
    /// Time without a sign of life from the worker after which the client sends `cancel`.
    pub inactivity_timeout: Duration,
    /// Time after a `cancel` (that one or the user's) without one before the worker is
    /// declared unresponsive.
    pub cancel_grace: Duration,
}

/// How much longer than asked for a wait for the worker may take before it counts as the
/// computer having slept. A busy computer is late by much less.
const SLEEP_GAP: Duration = Duration::from_secs(5);

impl ClientTimings {
    pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(100);
    pub const DEFAULT_INACTIVITY_TIMEOUT: Duration = Duration::from_secs(300);
    pub const DEFAULT_CANCEL_GRACE: Duration = Duration::from_secs(30);

    /// Default poll interval and grace with a custom inactivity timeout.
    pub fn with_inactivity_timeout(inactivity_timeout: Duration) -> Self {
        Self { inactivity_timeout, ..Self::default() }
    }
}

impl Default for ClientTimings {
    fn default() -> Self {
        Self {
            poll_interval: Self::DEFAULT_POLL_INTERVAL,
            inactivity_timeout: Self::DEFAULT_INACTIVITY_TIMEOUT,
            cancel_grace: Self::DEFAULT_CANCEL_GRACE,
        }
    }
}

/// Health of the connection to the worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientState {
    /// Requests can be sent.
    Ready,
    /// The worker broke the protocol. Its state is unknown. Stop it.
    Broken,
    /// The worker sent nothing for the inactivity timeout plus the cancel grace. The owner
    /// must kill it (unless a mount may be active).
    Unresponsive,
    /// The worker's stdout closed or its stdin can't be written: the process is gone.
    Exited,
}

/// One message from the reader thread.
enum LineMsg {
    Line(Vec<u8>),
    TooLong,
    Eof,
    Failed,
}

enum LineRead {
    Line,
    TooLong,
    Eof,
}

/// Read one `\n` terminated line into `out` (terminator removed), refusing lines longer
/// than `max` bytes. A partial line at end of input counts as end of input.
fn read_limited_line<R: BufRead>(reader: &mut R, out: &mut Vec<u8>, max: usize) -> io::Result<LineRead> {
    loop {
        let available = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if available.is_empty() {
            return Ok(LineRead::Eof);
        }
        match available.iter().position(|b| *b == b'\n') {
            Some(i) => {
                if out.len() + i > max {
                    reader.consume(i + 1);
                    return Ok(LineRead::TooLong);
                }
                out.extend_from_slice(&available[..i]);
                reader.consume(i + 1);
                return Ok(LineRead::Line);
            }
            None => {
                let n = available.len();
                if out.len() + n > max {
                    reader.consume(n);
                    return Ok(LineRead::TooLong);
                }
                out.extend_from_slice(available);
                reader.consume(n);
            }
        }
    }
}

/// Reader thread body. Forwards lines until end of input. When nobody listens any more,
/// or framing is lost, it keeps draining to end of input so the worker never blocks on a
/// full pipe.
fn reader_loop<R: BufRead>(mut reader: R, tx: SyncSender<LineMsg>) {
    let mut listening = true;
    loop {
        let mut line = Vec::new();
        let msg = match read_limited_line(&mut reader, &mut line, MAX_LINE_BYTES) {
            Ok(LineRead::Line) => LineMsg::Line(line),
            Ok(LineRead::TooLong) => LineMsg::TooLong,
            Ok(LineRead::Eof) => LineMsg::Eof,
            Err(_) => LineMsg::Failed,
        };
        let framing_lost = matches!(msg, LineMsg::TooLong);
        let finished = matches!(msg, LineMsg::Eof | LineMsg::Failed);
        if listening && tx.send(msg).is_err() {
            listening = false;
        }
        if finished {
            return;
        }
        if framing_lost {
            let _ = io::copy(&mut reader, &mut io::sink());
            return;
        }
    }
}

/// Lines buffered between the reader thread and the client. Bounds memory and gives the
/// worker back pressure when the caller is slow.
const LINE_CHANNEL_DEPTH: usize = 64;

/// The protocol client. See the module documentation.
pub struct ProtocolClient<W: Write> {
    writer: Option<W>,
    lines: Receiver<LineMsg>,
    next_id: u64,
    state: ClientState,
    timings: ClientTimings,
    /// Cancel requests whose `{}` answer hasn't arrived yet. Their responses may come
    /// before or after the target's final response and are consumed silently.
    pending_cancels: Vec<u64>,
}

impl<W: Write> ProtocolClient<W> {
    /// Start a client. `reader` is moved into a new thread that turns lines into messages.
    /// `writer` should be unbuffered (a pipe): request bytes, which may hold passwords, are
    /// written from a wiped buffer and mustn't linger in another userspace buffer.
    pub fn new<R: BufRead + Send + 'static>(reader: R, writer: W, timings: ClientTimings) -> LwResult<Self> {
        let (tx, rx) = mpsc::sync_channel(LINE_CHANNEL_DEPTH);
        thread::Builder::new()
            .name("lockwell-engine-stdout".into())
            .spawn(move || reader_loop(reader, tx))
            .map_err(|e| LwError::from_io(ErrorCode::Internal, "starting the engine reader thread", &e))?;
        Ok(Self {
            writer: Some(writer),
            lines: rx,
            next_id: 1,
            state: ClientState::Ready,
            timings,
            pending_cancels: Vec::new(),
        })
    }

    pub fn state(&self) -> ClientState {
        self.state
    }

    pub fn timings(&self) -> ClientTimings {
        self.timings
    }

    /// Record a contract breach found by the caller (for example a result that is well
    /// formed but inconsistent). No further requests are sent.
    pub fn mark_broken(&mut self) {
        if self.state == ClientState::Ready {
            self.state = ClientState::Broken;
        }
    }

    /// Close the worker's stdin. The worker treats that as "controller gone": it closes
    /// every handle, unmounts gracefully and exits. No further requests can be sent.
    pub fn close_writer(&mut self) {
        self.writer = None;
        if self.state == ClientState::Ready {
            self.state = ClientState::Exited;
        }
    }

    /// Send `op`, pass every event to `on_event`, and return the decoded result.
    ///
    /// * `cancel`: if it's already set, nothing is sent and the call fails with `CANCELLED`.
    ///   Otherwise it's polled every `poll_interval`. Once set, one `cancel` request is sent
    ///   for the running id and the call waits for the worker's final answer, as long as the
    ///   worker shows signs of life: after `cancel_grace` without one, it's given up on as
    ///   below, so a cancel always ends the call.
    /// * Inactivity: a sign of life is any line except a `progress` event that repeats the
    ///   counts before it, because a worker that waits for stalled storage can still write
    ///   those. Without one for `inactivity_timeout`, one `cancel` is sent. Without a
    ///   final answer within `cancel_grace`, the client becomes
    ///   [`ClientState::Unresponsive`] and the call fails with `NETWORK_UNAVAILABLE`, or
    ///   `WRITE_OUTCOME_UNKNOWN` for operations that write data. A `CANCELLED` answer to an
    ///   inactivity cancel is reported the same way, since the caller didn't cancel. Time in
    ///   which this process didn't run either (the computer slept) doesn't count.
    /// * The worker exiting fails the call with `INTERNAL`, or `WRITE_OUTCOME_UNKNOWN` for
    ///   operations that write data.
    /// * An error returned by `on_event` marks the client broken. If the request writes
    ///   data, a protocol breach leaves the write outcome unknown.
    pub fn call<T: DeserializeOwned>(
        &mut self,
        op: RequestOp<'_>,
        cancel: Option<&CancelToken>,
        on_event: &mut dyn FnMut(Event) -> LwResult<()>,
    ) -> LwResult<T> {
        self.call_with_deadline(op, cancel, None, on_event)
    }

    /// Like [`ProtocolClient::call`] without a cancel token, for a request that must get its
    /// final answer within `limit` in total. Used for the first `hello` of a new worker: a
    /// worker that hangs while it starts is given up on long before the inactivity timeout.
    /// When `limit` passes, no `cancel` is sent. The client becomes
    /// [`ClientState::Unresponsive`] and the call fails like a stall that outlived the
    /// cancel grace.
    pub(crate) fn call_within<T: DeserializeOwned>(
        &mut self,
        op: RequestOp<'_>,
        limit: Duration,
        on_event: &mut dyn FnMut(Event) -> LwResult<()>,
    ) -> LwResult<T> {
        self.call_with_deadline(op, None, Some(Instant::now() + limit), on_event)
    }

    fn call_with_deadline<T: DeserializeOwned>(
        &mut self,
        op: RequestOp<'_>,
        cancel: Option<&CancelToken>,
        deadline: Option<Instant>,
        on_event: &mut dyn FnMut(Event) -> LwResult<()>,
    ) -> LwResult<T> {
        let writes_data = op.writes_data();
        let value = self.call_value(op, cancel, deadline, on_event)?;
        serde_json::from_value(value)
            .map_err(|_| self.fail_broken("worker result has missing or invalid fields", writes_data))
    }

    fn call_value(
        &mut self,
        op: RequestOp<'_>,
        cancel: Option<&CancelToken>,
        deadline: Option<Instant>,
        on_event: &mut dyn FnMut(Event) -> LwResult<()>,
    ) -> LwResult<serde_json::Value> {
        self.ensure_ready()?;
        if let Some(token) = cancel {
            // Already cancelled: don't start anything.
            token.check()?;
        }
        let writes_data = op.writes_data();
        let id = self.allocate_id();
        let request = Request::new(id, op);
        let line = protocol::encode_request(&request)?;
        self.write_line(&line, writes_data)?;
        // Wipe the request bytes (they may hold a password) before waiting for the answer.
        drop(line);

        let mut last_activity = Instant::now();
        let mut last_counts = None;
        let mut cancel_sent = false;
        let mut user_cancelled: Option<Instant> = None;
        let mut stalled_since: Option<Instant> = None;
        let mut deadline = deadline;
        loop {
            let polled = Instant::now();
            let received = self.lines.recv_timeout(self.timings.poll_interval);
            if let Some(slept) = polled.elapsed().checked_sub(self.timings.poll_interval + SLEEP_GAP) {
                // A wait this much longer than asked for means the computer slept. On Windows
                // the clock runs on meanwhile, and the worker couldn't do anything either.
                last_activity += slept;
                for time in [&mut user_cancelled, &mut stalled_since, &mut deadline].into_iter().flatten() {
                    *time += slept;
                }
            }
            match received {
                Ok(LineMsg::Line(bytes)) => {
                    let incoming = match protocol::decode_line(&bytes) {
                        Ok(incoming) => incoming,
                        Err(e) => return Err(self.fail_broken(e.describe(), writes_data)),
                    };
                    let counts = match &incoming {
                        Incoming::Event(EventLine { event: Event::Progress(p), .. }) => {
                            Some((p.files_done, p.bytes_done))
                        }
                        _ => None,
                    };
                    if counts.is_none() || counts != last_counts {
                        last_activity = Instant::now();
                    }
                    last_counts = counts.or(last_counts);
                    match incoming {
                        Incoming::Event(ev) if ev.id == id => {
                            if let Err(e) = on_event(ev.event) {
                                self.state = ClientState::Broken;
                                return Err(unknown_if_writing(e, writes_data));
                            }
                        }
                        Incoming::Response(resp) if resp.id == id => {
                            if resp.ok {
                                return resp
                                    .result
                                    .ok_or_else(|| self.fail_broken("worker response has no result", writes_data));
                            }
                            let body = match resp.error {
                                Some(body) => body,
                                None => return Err(self.fail_broken("worker error response has no error", writes_data)),
                            };
                            let err = protocol::error_from_body(&body);
                            if stalled_since.is_some() && err.code == ErrorCode::Cancelled {
                                return Err(stall_error(
                                    writes_data,
                                    "storage stopped responding and the operation was stopped",
                                ));
                            }
                            return Err(err);
                        }
                        Incoming::Response(resp) if self.take_pending_cancel(resp.id) => {}
                        _ => return Err(self.fail_broken("worker line has an unexpected id", writes_data)),
                    }
                }
                Ok(LineMsg::TooLong) => {
                    return Err(self.fail_broken("worker line is longer than the protocol limit", writes_data));
                }
                Ok(LineMsg::Eof | LineMsg::Failed) | Err(RecvTimeoutError::Disconnected) => {
                    self.state = ClientState::Exited;
                    return Err(exit_error(writes_data));
                }
                Err(RecvTimeoutError::Timeout) => {}
            }

            if deadline.is_some_and(|d| Instant::now() >= d) {
                self.state = ClientState::Unresponsive;
                return Err(stall_error(writes_data, "the engine worker didn't answer in time"));
            }
            if !cancel_sent && cancel.is_some_and(CancelToken::is_cancelled) {
                self.send_cancel(id, writes_data)?;
                cancel_sent = true;
                user_cancelled = Some(Instant::now());
            }
            if let Some(since) = user_cancelled
                && since.max(last_activity).elapsed() >= self.timings.cancel_grace
            {
                self.state = ClientState::Unresponsive;
                return Err(stall_error(writes_data, "the operation was cancelled, but the storage doesn't answer"));
            }
            match stalled_since {
                None if last_activity.elapsed() >= self.timings.inactivity_timeout => {
                    if !cancel_sent {
                        self.send_cancel(id, writes_data)?;
                        cancel_sent = true;
                    }
                    stalled_since = Some(Instant::now());
                }
                Some(since) if since.elapsed() >= self.timings.cancel_grace => {
                    self.state = ClientState::Unresponsive;
                    return Err(stall_error(writes_data, "the engine stopped responding"));
                }
                _ => {}
            }
        }
    }

    fn ensure_ready(&self) -> LwResult<()> {
        match self.state {
            ClientState::Ready => Ok(()),
            ClientState::Broken => Err(LwError::internal("engine worker broke the protocol earlier and can't be used")),
            ClientState::Unresponsive => {
                Err(LwError::internal("engine worker stopped responding earlier and can't be used"))
            }
            ClientState::Exited => Err(LwError::internal("engine worker isn't running")),
        }
    }

    fn allocate_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    fn write_line(&mut self, line: &[u8], writes_data: bool) -> LwResult<()> {
        let Some(writer) = self.writer.as_mut() else {
            self.state = ClientState::Exited;
            return Err(LwError::internal("engine worker input is closed"));
        };
        let result = writer.write_all(line).and_then(|()| writer.flush());
        if result.is_err() {
            // The worker can't read requests any more: it has exited or is exiting.
            self.state = ClientState::Exited;
            return Err(exit_error(writes_data));
        }
        Ok(())
    }

    fn send_cancel(&mut self, target: u64, writes_data: bool) -> LwResult<()> {
        let id = self.allocate_id();
        let line = protocol::encode_request(&Request::new(id, RequestOp::Cancel { target }))?;
        self.write_line(&line, writes_data)?;
        self.pending_cancels.push(id);
        Ok(())
    }

    fn take_pending_cancel(&mut self, id: u64) -> bool {
        match self.pending_cancels.iter().position(|p| *p == id) {
            Some(i) => {
                self.pending_cancels.swap_remove(i);
                true
            }
            None => false,
        }
    }

    fn fail_broken(&mut self, why: &str, writes_data: bool) -> LwError {
        self.state = ClientState::Broken;
        unknown_if_writing(LwError::internal(format!("engine protocol violation: {why}")), writes_data)
    }
}

fn unknown_if_writing(error: LwError, writes_data: bool) -> LwError {
    if writes_data {
        LwError::new(ErrorCode::WriteOutcomeUnknown, error.message)
    } else {
        error
    }
}

fn exit_error(writes_data: bool) -> LwError {
    if writes_data {
        LwError::new(ErrorCode::WriteOutcomeUnknown, "the engine worker stopped unexpectedly while writing")
    } else {
        LwError::internal("the engine worker stopped unexpectedly")
    }
}

fn stall_error(writes_data: bool, why: &str) -> LwError {
    if writes_data {
        LwError::new(ErrorCode::WriteOutcomeUnknown, format!("{why}, so the written state is unknown"))
    } else {
        LwError::new(ErrorCode::NetworkUnavailable, why)
    }
}

#[cfg(test)]
pub(crate) mod test_pipes {
    //! In-memory pipes for driving a [`ProtocolClient`] from a scripted worker thread.

    use std::io::{self, BufRead, Read, Write};
    use std::sync::mpsc::{self, Receiver, Sender};

    /// Read end fed by a channel of byte chunks. Dropping every sender gives end of input.
    pub struct ChanReader {
        rx: Receiver<Vec<u8>>,
        chunk: Vec<u8>,
        pos: usize,
    }

    impl Read for ChanReader {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            let n = {
                let avail = self.fill_buf()?;
                let n = avail.len().min(out.len());
                out[..n].copy_from_slice(&avail[..n]);
                n
            };
            self.consume(n);
            Ok(n)
        }
    }

    impl BufRead for ChanReader {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            while self.pos == self.chunk.len() {
                match self.rx.recv() {
                    Ok(chunk) => {
                        self.chunk = chunk;
                        self.pos = 0;
                    }
                    Err(_) => return Ok(&[]),
                }
            }
            Ok(&self.chunk[self.pos..])
        }

        fn consume(&mut self, amt: usize) {
            self.pos += amt;
        }
    }

    /// Write end that forwards each write as one chunk.
    pub struct ChanWriter {
        tx: Sender<Vec<u8>>,
    }

    impl Write for ChanWriter {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.tx.send(data.to_vec()).map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A pipe: `(writer, reader)`.
    pub fn pipe() -> (ChanWriter, ChanReader) {
        let (tx, rx) = mpsc::channel();
        (ChanWriter { tx }, ChanReader { rx, chunk: Vec::new(), pos: 0 })
    }

    /// Line reader for the scripted worker side.
    pub struct Lines {
        reader: ChanReader,
    }

    impl Lines {
        pub fn new(reader: ChanReader) -> Self {
            Self { reader }
        }

        /// Next request as JSON, or `None` at end of input.
        pub fn next_json(&mut self) -> Option<serde_json::Value> {
            let mut line = String::new();
            match self.reader.read_line(&mut line) {
                Ok(0) | Err(_) => None,
                Ok(_) => Some(serde_json::from_str(line.trim_end()).expect("client sent invalid JSON")),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_pipes::{ChanReader, ChanWriter, Lines, pipe};
    use super::*;
    use crate::protocol::{EmptyResult, TreeResult};
    use lockwell_core::Secret;
    use serde_json::{Value, json};
    use std::io::BufReader;
    use std::thread::JoinHandle;

    type Client = ProtocolClient<ChanWriter>;

    /// Spawn a scripted worker. It gets the request lines and a writer for its stdout.
    fn harness<F>(timings: ClientTimings, script: F) -> (Client, JoinHandle<()>)
    where
        F: FnOnce(Lines, ChanWriter) + Send + 'static,
    {
        let (req_w, req_r) = pipe();
        let (resp_w, resp_r) = pipe();
        let client = ProtocolClient::new(BufReader::new(resp_r), req_w, timings).unwrap();
        let worker = thread::spawn(move || script(Lines::new(req_r), resp_w));
        (client, worker)
    }

    fn fast() -> ClientTimings {
        ClientTimings {
            poll_interval: Duration::from_millis(10),
            inactivity_timeout: Duration::from_secs(10),
            cancel_grace: Duration::from_secs(10),
        }
    }

    fn send(w: &mut ChanWriter, v: Value) {
        let mut line = serde_json::to_vec(&v).unwrap();
        line.push(b'\n');
        w.write_all(&line).unwrap();
    }

    fn no_events() -> impl FnMut(Event) -> LwResult<()> {
        |_| Ok(())
    }

    #[test]
    fn events_then_response() {
        let (mut client, worker) = harness(fast(), |mut lines, mut out| {
            let req = lines.next_json().unwrap();
            assert_eq!(req["op"], "listTree");
            assert_eq!(req["v"], 1);
            let id = req["id"].as_u64().unwrap();
            send(
                &mut out,
                json!({"v":1,"id":id,"event":"progress","filesDone":0,"filesTotal":0,"bytesDone":0,"bytesTotal":0}),
            );
            send(&mut out, json!({"v":1,"id":id,"event":"entry","path":"a","kind":"dir","size":0}));
            send(&mut out, json!({"v":1,"id":id,"event":"entry","path":"a/b.txt","kind":"file","size":5}));
            send(&mut out, json!({"v":1,"id":id,"ok":true,"result":{"files":1,"dirs":1,"bytes":5}}));
            // A second request gets the next id.
            let req = lines.next_json().unwrap();
            assert_eq!(req["id"].as_u64().unwrap(), id + 1);
            send(&mut out, json!({"v":1,"id":id + 1,"ok":true,"result":{}}));
        });
        let mut events = Vec::new();
        let result: TreeResult = client
            .call(RequestOp::ListTree { handle: "h", hashes: false, skip_damaged: false }, None, &mut |e| {
                events.push(e);
                Ok(())
            })
            .unwrap();
        assert_eq!(result, TreeResult { files: 1, dirs: 1, bytes: 5, damaged_entries: 0 });
        assert_eq!(events.len(), 3);
        let _: EmptyResult = client.call(RequestOp::Close { handle: "h" }, None, &mut no_events()).unwrap();
        assert_eq!(client.state(), ClientState::Ready);
        worker.join().unwrap();
    }

    fn progress(id: &Value, files: u64, bytes: u64) -> Value {
        json!({"v":1,"id":id,"event":"progress","filesDone":files,"filesTotal":0,"bytesDone":bytes,"bytesTotal":0})
    }

    /// Audit 2026-12-15, finding 10: a worker that waits for stalled storage can go on writing
    /// the same counts. That's not a sign of life, so the operation still ends.
    #[test]
    fn progress_that_repeats_its_counts_is_a_stall() {
        let timings = ClientTimings {
            poll_interval: Duration::from_millis(10),
            inactivity_timeout: Duration::from_millis(200),
            cancel_grace: Duration::from_millis(200),
        };
        let (mut client, worker) = harness(timings, |mut lines, mut out| {
            let id = lines.next_json().unwrap()["id"].clone();
            // New counts keep it alive, for longer than the timeout.
            for files in 0..8 {
                send(&mut out, progress(&id, files, 0));
                thread::sleep(Duration::from_millis(50));
            }
            // Then nothing moves any more.
            for _ in 0..40 {
                if out.write_all(&[serde_json::to_vec(&progress(&id, 7, 0)).unwrap(), vec![b'\n']].concat()).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }
        });
        let started = Instant::now();
        let op = RequestOp::ListTree { handle: "h", hashes: true, skip_damaged: false };
        let error = client.call::<TreeResult>(op, None, &mut no_events()).unwrap_err();
        assert_eq!(error.code, ErrorCode::NetworkUnavailable, "{error}");
        assert_eq!(client.state(), ClientState::Unresponsive);
        assert!(started.elapsed() >= Duration::from_millis(600), "{:?}", started.elapsed());
        drop(client);
        worker.join().unwrap();
    }

    /// A cancel always ends the call, also when the storage never answers again.
    #[test]
    fn a_cancel_is_never_waited_for_forever() {
        let timings = ClientTimings { cancel_grace: Duration::from_millis(150), ..fast() };
        let (mut client, worker) = harness(timings, |mut lines, mut out| {
            let id = lines.next_json().unwrap()["id"].clone();
            assert_eq!(lines.next_json().unwrap()["op"], "cancel");
            for _ in 0..40 {
                let line = [serde_json::to_vec(&progress(&id, 1, 1)).unwrap(), vec![b'\n']].concat();
                if out.write_all(&line).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }
        });
        let cancel = CancelToken::new();
        let later = cancel.clone();
        let canceller = thread::spawn(move || {
            thread::sleep(Duration::from_millis(50));
            later.cancel();
        });
        let op = RequestOp::ImportTree { handle: "h", source_root: "/s" };
        let error = client.call::<TreeResult>(op, Some(&cancel), &mut no_events()).unwrap_err();
        assert_eq!(error.code, ErrorCode::WriteOutcomeUnknown, "{error}");
        assert_eq!(client.state(), ClientState::Unresponsive);
        canceller.join().unwrap();
        drop(client);
        worker.join().unwrap();
    }

    #[test]
    fn password_reaches_worker_intact() {
        let (mut client, worker) = harness(fast(), |mut lines, mut out| {
            let req = lines.next_json().unwrap();
            assert_eq!(req["password"], "pässword \"with\" quotes");
            assert_eq!(req["vaultDir"], "/v");
            send(
                &mut out,
                json!({"v":1,"id":req["id"],"ok":true,"result":{"handle":"0123456789abcdef0123456789abcdef","engineVaultId":"b5d77645-c6e4-4b1a-9b75-292837438940"}}),
            );
        });
        let pw = Secret::from_string("pässword \"with\" quotes".into());
        let r: crate::protocol::AuthenticateResult = client
            .call(
                RequestOp::Authenticate { vault_dir: "/v", password: protocol::SecretStr(&pw) },
                None,
                &mut no_events(),
            )
            .unwrap();
        assert_eq!(r.handle, "0123456789abcdef0123456789abcdef");
        worker.join().unwrap();
    }

    #[test]
    fn wrong_id_breaks_client() {
        let (mut client, worker) = harness(fast(), |mut lines, mut out| {
            let req = lines.next_json().unwrap();
            let id = req["id"].as_u64().unwrap();
            send(&mut out, json!({"v":1,"id":id + 5,"ok":true,"result":{}}));
        });
        let err = client.call::<EmptyResult>(RequestOp::Hello, None, &mut no_events()).unwrap_err();
        assert_eq!(err.code, ErrorCode::Internal);
        assert!(err.message.contains("unexpected id"));
        assert_eq!(client.state(), ClientState::Broken);
        // Later calls fail without sending anything.
        let err = client.call::<EmptyResult>(RequestOp::Hello, None, &mut no_events()).unwrap_err();
        assert_eq!(err.code, ErrorCode::Internal);
        worker.join().unwrap();
    }

    #[test]
    fn protocol_error_with_id_zero_breaks_client() {
        let (mut client, worker) = harness(fast(), |mut lines, mut out| {
            lines.next_json().unwrap();
            send(&mut out, json!({"v":1,"id":0,"ok":false,"error":{"code":"PROTOCOL","message":"line too long"}}));
        });
        let err = client.call::<EmptyResult>(RequestOp::Hello, None, &mut no_events()).unwrap_err();
        assert_eq!(err.code, ErrorCode::Internal);
        assert_eq!(client.state(), ClientState::Broken);
        worker.join().unwrap();
    }

    #[test]
    fn event_for_other_id_breaks_client() {
        let (mut client, worker) = harness(fast(), |mut lines, mut out| {
            let req = lines.next_json().unwrap();
            let id = req["id"].as_u64().unwrap();
            send(
                &mut out,
                json!({"v":1,"id":id + 1,"event":"progress","filesDone":0,"filesTotal":0,"bytesDone":0,"bytesTotal":0}),
            );
        });
        let err = client.call::<EmptyResult>(RequestOp::Hello, None, &mut no_events()).unwrap_err();
        assert_eq!(err.code, ErrorCode::Internal);
        assert_eq!(client.state(), ClientState::Broken);
        worker.join().unwrap();
    }

    #[test]
    fn oversize_line_breaks_client() {
        let (mut client, worker) = harness(fast(), |mut lines, mut out| {
            lines.next_json().unwrap();
            // Exactly one byte over the limit, then a newline and a valid response that
            // must never be accepted.
            let mut big = vec![b' '; MAX_LINE_BYTES + 1];
            big.push(b'\n');
            out.write_all(&big).unwrap();
            send(&mut out, json!({"v":1,"id":1,"ok":true,"result":{}}));
        });
        let err = client.call::<EmptyResult>(RequestOp::Hello, None, &mut no_events()).unwrap_err();
        assert_eq!(err.code, ErrorCode::Internal);
        assert!(err.message.contains("longer than"));
        assert_eq!(client.state(), ClientState::Broken);
        worker.join().unwrap();
    }

    #[test]
    fn line_of_exactly_the_limit_is_accepted() {
        let (mut client, worker) = harness(fast(), |mut lines, mut out| {
            let req = lines.next_json().unwrap();
            let mut line = serde_json::to_vec(&json!({"v":1,"id":req["id"],"ok":true,"result":{}})).unwrap();
            // Pad with JSON whitespace up to exactly MAX_LINE_BYTES.
            line.resize(MAX_LINE_BYTES, b' ');
            line.push(b'\n');
            out.write_all(&line).unwrap();
        });
        let _: EmptyResult = client.call(RequestOp::Hello, None, &mut no_events()).unwrap();
        worker.join().unwrap();
    }

    #[test]
    fn malformed_json_breaks_client() {
        let (mut client, worker) = harness(fast(), |mut lines, mut out| {
            lines.next_json().unwrap();
            out.write_all(b"{\"v\":1,\"id\":1,\"ok\":tru\n").unwrap();
        });
        let err = client.call::<EmptyResult>(RequestOp::Hello, None, &mut no_events()).unwrap_err();
        assert_eq!(err.code, ErrorCode::Internal);
        assert_eq!(client.state(), ClientState::Broken);
        worker.join().unwrap();
    }

    #[test]
    fn protocol_violation_during_a_writing_operation_is_write_outcome_unknown() {
        // The owner kills a worker that broke the protocol, possibly in the middle of the
        // write, so what reached storage is unknown. INTERNAL would invite a caller to treat
        // the write as not done.
        let (mut client, worker) = harness(fast(), |mut lines, mut out| {
            lines.next_json().unwrap();
            out.write_all(b"garbage that isn't json\n").unwrap();
        });
        let err = client
            .call::<TreeResult>(RequestOp::ImportTree { handle: "h", source_root: "/s" }, None, &mut no_events())
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::WriteOutcomeUnknown);
        assert!(err.message.contains("protocol violation"), "{}", err.message);
        assert_eq!(client.state(), ClientState::Broken);
        // Later calls send nothing and fail with INTERNAL: nothing was written by them.
        let err = client.call::<EmptyResult>(RequestOp::Hello, None, &mut no_events()).unwrap_err();
        assert_eq!(err.code, ErrorCode::Internal);
        worker.join().unwrap();
    }

    #[test]
    fn stray_event_during_rewrap_commit_is_write_outcome_unknown() {
        let pw = Secret::from_string("new password".into());
        let op = lockwell_core::OperationId::parse("11111111-2222-4333-8444-555555555555").unwrap();
        let (mut client, worker) = harness(fast(), |mut lines, mut out| {
            let req = lines.next_json().unwrap();
            send(
                &mut out,
                json!({"v":1,"id":req["id"],"event":"progress","filesDone":0,"filesTotal":0,"bytesDone":0,"bytesTotal":0}),
            );
        });
        let request =
            RequestOp::RewrapCommit { vault_dir: "/v", operation_id: op, new_password: protocol::SecretStr(&pw) };
        let err = client
            .call::<EmptyResult>(request, None, &mut |_| {
                Err(LwError::internal("event sent for an operation that has no events"))
            })
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::WriteOutcomeUnknown);
        assert_eq!(client.state(), ClientState::Broken);
        worker.join().unwrap();
    }

    #[test]
    fn wrong_result_shape_after_a_writing_operation_is_write_outcome_unknown() {
        let (mut client, worker) = harness(fast(), |mut lines, mut out| {
            let req = lines.next_json().unwrap();
            send(&mut out, json!({"v":1,"id":req["id"],"ok":true,"result":{"files":"three"}}));
        });
        let err = client
            .call::<TreeResult>(
                RequestOp::ExportTree { handle: "h", dest_root: "/d", skip_damaged: false },
                None,
                &mut no_events(),
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::WriteOutcomeUnknown);
        assert_eq!(client.state(), ClientState::Broken);
        worker.join().unwrap();
    }

    #[test]
    fn result_of_wrong_shape_breaks_client() {
        let (mut client, worker) = harness(fast(), |mut lines, mut out| {
            let req = lines.next_json().unwrap();
            send(&mut out, json!({"v":1,"id":req["id"],"ok":true,"result":{"files":"three"}}));
        });
        let err = client
            .call::<TreeResult>(
                RequestOp::ListTree { handle: "h", hashes: false, skip_damaged: false },
                None,
                &mut no_events(),
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Internal);
        assert_eq!(client.state(), ClientState::Broken);
        worker.join().unwrap();
    }

    #[test]
    fn early_eof_is_an_exit() {
        let (mut client, worker) = harness(fast(), |mut lines, out| {
            lines.next_json().unwrap();
            drop(out);
        });
        let err = client
            .call::<EmptyResult>(
                RequestOp::ListTree { handle: "h", hashes: false, skip_damaged: false },
                None,
                &mut no_events(),
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Internal);
        assert_eq!(client.state(), ClientState::Exited);
        worker.join().unwrap();
    }

    #[test]
    fn early_eof_during_import_is_write_outcome_unknown() {
        let (mut client, worker) = harness(fast(), |mut lines, mut out| {
            let req = lines.next_json().unwrap();
            // A partial line, then the process dies.
            out.write_all(format!("{{\"v\":1,\"id\":{},\"ev", req["id"]).as_bytes()).unwrap();
        });
        let err = client
            .call::<TreeResult>(RequestOp::ImportTree { handle: "h", source_root: "/s" }, None, &mut no_events())
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::WriteOutcomeUnknown);
        assert_eq!(client.state(), ClientState::Exited);
        worker.join().unwrap();
    }

    #[test]
    fn write_failure_is_an_exit() {
        let (req_w, req_r) = pipe();
        let (_resp_w, resp_r) = pipe();
        drop(req_r);
        let mut client = ProtocolClient::new(BufReader::new(resp_r), req_w, fast()).unwrap();
        let err = client.call::<EmptyResult>(RequestOp::Hello, None, &mut no_events()).unwrap_err();
        assert_eq!(err.code, ErrorCode::Internal);
        assert_eq!(client.state(), ClientState::Exited);
    }

    #[test]
    fn error_responses_map_to_core_codes() {
        let codes = ["AUTH_FAILED_OR_KEY_METADATA_INVALID", "PAYLOAD_MISSING", "PROTOCOL", "NOT_A_CODE", "CANCELLED"];
        let (mut client, worker) = harness(fast(), move |mut lines, mut out| {
            for code in codes {
                let req = lines.next_json().unwrap();
                send(&mut out, json!({"v":1,"id":req["id"],"ok":false,"error":{"code":code,"message":"m"}}));
            }
        });
        let expected = [
            ErrorCode::AuthFailedOrKeyMetadataInvalid,
            ErrorCode::PayloadMissing,
            ErrorCode::Internal,
            ErrorCode::Internal,
            ErrorCode::Cancelled,
        ];
        for code in expected {
            let err = client.call::<EmptyResult>(RequestOp::Hello, None, &mut no_events()).unwrap_err();
            assert_eq!(err.code, code);
            // An error response is a normal answer: the client stays usable.
            assert_eq!(client.state(), ClientState::Ready);
        }
        worker.join().unwrap();
    }

    #[test]
    fn cancel_token_sends_one_cancel_request() {
        let token = CancelToken::new();
        let remote = token.clone();
        let (mut client, worker) = harness(fast(), move |mut lines, mut out| {
            let req = lines.next_json().unwrap();
            let id = req["id"].as_u64().unwrap();
            send(
                &mut out,
                json!({"v":1,"id":id,"event":"progress","filesDone":1,"filesTotal":0,"bytesDone":0,"bytesTotal":0}),
            );
            remote.cancel();
            let cancel = lines.next_json().unwrap();
            assert_eq!(cancel["op"], "cancel");
            assert_eq!(cancel["target"].as_u64().unwrap(), id);
            let cancel_id = cancel["id"].as_u64().unwrap();
            assert_ne!(cancel_id, id);
            // Give the client several poll intervals: it mustn't send a second cancel.
            thread::sleep(Duration::from_millis(100));
            send(&mut out, json!({"v":1,"id":cancel_id,"ok":true,"result":{}}));
            send(&mut out, json!({"v":1,"id":id,"ok":false,"error":{"code":"CANCELLED","message":"cancelled"}}));
            // The next request proves no extra cancel was queued before it.
            let next = lines.next_json().unwrap();
            assert_eq!(next["op"], "close");
            send(&mut out, json!({"v":1,"id":next["id"],"ok":true,"result":{}}));
        });
        let err = client
            .call::<TreeResult>(
                RequestOp::ImportTree { handle: "h", source_root: "/s" },
                Some(&token),
                &mut no_events(),
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Cancelled);
        assert_eq!(client.state(), ClientState::Ready);
        let _: EmptyResult = client.call(RequestOp::Close { handle: "h" }, None, &mut no_events()).unwrap();
        worker.join().unwrap();
    }

    #[test]
    fn already_cancelled_token_sends_nothing() {
        let token = CancelToken::new();
        token.cancel();
        let (mut client, worker) = harness(fast(), |mut lines, _out| {
            // The first thing the worker sees is end of input: no request was sent.
            assert!(lines.next_json().is_none());
        });
        let err = client
            .call::<TreeResult>(
                RequestOp::ImportTree { handle: "h", source_root: "/s" },
                Some(&token),
                &mut no_events(),
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Cancelled);
        assert_eq!(client.state(), ClientState::Ready);
        client.close_writer();
        worker.join().unwrap();
    }

    #[test]
    fn late_cancel_answer_is_consumed_by_next_call() {
        let token = CancelToken::new();
        let remote = token.clone();
        let (mut client, worker) = harness(fast(), move |mut lines, mut out| {
            let req = lines.next_json().unwrap();
            let id = req["id"].as_u64().unwrap();
            remote.cancel();
            let cancel = lines.next_json().unwrap();
            let cancel_id = cancel["id"].as_u64().unwrap();
            // The operation finished before the cancel landed. The worker answers the
            // target first and the cancel afterwards, with an error.
            send(&mut out, json!({"v":1,"id":id,"ok":true,"result":{"files":0,"dirs":0,"bytes":0}}));
            let next = lines.next_json().unwrap();
            send(
                &mut out,
                json!({"v":1,"id":cancel_id,"ok":false,"error":{"code":"PROTOCOL","message":"no such request"}}),
            );
            send(&mut out, json!({"v":1,"id":next["id"],"ok":true,"result":{}}));
        });
        let r: TreeResult = client
            .call(
                RequestOp::ListTree { handle: "h", hashes: false, skip_damaged: false },
                Some(&token),
                &mut no_events(),
            )
            .unwrap();
        assert_eq!(r.files, 0);
        let _: EmptyResult = client.call(RequestOp::Close { handle: "h" }, None, &mut no_events()).unwrap();
        assert_eq!(client.state(), ClientState::Ready);
        worker.join().unwrap();
    }

    #[test]
    fn inactivity_sends_cancel_then_gives_up() {
        let timings = ClientTimings {
            poll_interval: Duration::from_millis(10),
            inactivity_timeout: Duration::from_millis(150),
            cancel_grace: Duration::from_millis(150),
        };
        let (tx, rx) = mpsc::channel();
        let (mut client, worker) = harness(timings, move |mut lines, out| {
            let req = lines.next_json().unwrap();
            let cancel = lines.next_json().unwrap();
            tx.send((req, cancel)).unwrap();
            // Never answer. Keep stdout open until the client closes stdin.
            while lines.next_json().is_some() {}
            drop(out);
        });
        let started = Instant::now();
        let err = client
            .call::<TreeResult>(
                RequestOp::ExportTree { handle: "h", dest_root: "/d", skip_damaged: false },
                None,
                &mut no_events(),
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::WriteOutcomeUnknown);
        assert!(started.elapsed() >= Duration::from_millis(300));
        assert_eq!(client.state(), ClientState::Unresponsive);
        let (req, cancel) = rx.recv().unwrap();
        assert_eq!(cancel["op"], "cancel");
        assert_eq!(cancel["target"], req["id"]);
        client.close_writer();
        worker.join().unwrap();
    }

    #[test]
    fn call_within_gives_up_at_the_limit_without_a_cancel() {
        // Long inactivity timings: only the limit can end the call early.
        let (tx, rx) = mpsc::channel();
        let (mut client, worker) = harness(fast(), move |mut lines, out| {
            let mut seen = Vec::new();
            // Never answer. Record every request until the client closes stdin.
            while let Some(req) = lines.next_json() {
                seen.push(req["op"].as_str().unwrap_or_default().to_string());
            }
            tx.send(seen).unwrap();
            drop(out);
        });
        let started = Instant::now();
        let err = client
            .call_within::<EmptyResult>(RequestOp::Hello, Duration::from_millis(200), &mut no_events())
            .unwrap_err();
        let waited = started.elapsed();
        assert_eq!(err.code, ErrorCode::NetworkUnavailable);
        assert!(waited >= Duration::from_millis(200), "{waited:?}");
        assert!(waited < Duration::from_secs(5), "{waited:?}");
        assert_eq!(client.state(), ClientState::Unresponsive);
        client.close_writer();
        assert_eq!(rx.recv().unwrap(), vec!["hello".to_string()], "no cancel was sent");
        worker.join().unwrap();
    }

    #[test]
    fn call_within_returns_an_answer_that_arrives_in_time() {
        let (mut client, worker) = harness(fast(), |mut lines, mut out| {
            let req = lines.next_json().unwrap();
            thread::sleep(Duration::from_millis(50));
            send(&mut out, json!({"v":1,"id":req["id"],"ok":true,"result":{}}));
        });
        let _: EmptyResult = client.call_within(RequestOp::Hello, Duration::from_secs(5), &mut no_events()).unwrap();
        assert_eq!(client.state(), ClientState::Ready);
        worker.join().unwrap();
    }

    #[test]
    fn inactivity_on_read_only_op_is_network_unavailable() {
        let timings = ClientTimings {
            poll_interval: Duration::from_millis(10),
            inactivity_timeout: Duration::from_millis(100),
            cancel_grace: Duration::from_secs(5),
        };
        let (mut client, worker) = harness(timings, |mut lines, mut out| {
            let req = lines.next_json().unwrap();
            let cancel = lines.next_json().unwrap();
            // The worker reacts to the inactivity cancel within the grace period.
            send(&mut out, json!({"v":1,"id":cancel["id"],"ok":true,"result":{}}));
            send(&mut out, json!({"v":1,"id":req["id"],"ok":false,"error":{"code":"CANCELLED","message":"cancelled"}}));
        });
        let err = client
            .call::<TreeResult>(
                RequestOp::ListTree { handle: "h", hashes: true, skip_damaged: false },
                None,
                &mut no_events(),
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::NetworkUnavailable);
        assert_eq!(client.state(), ClientState::Ready);
        worker.join().unwrap();
    }

    #[test]
    fn steady_events_keep_a_slow_operation_alive() {
        let timings = ClientTimings {
            poll_interval: Duration::from_millis(10),
            inactivity_timeout: Duration::from_millis(750),
            cancel_grace: Duration::from_secs(1),
        };
        let (mut client, worker) = harness(timings, |mut lines, mut out| {
            let req = lines.next_json().unwrap();
            let id = req["id"].as_u64().unwrap();
            // Run longer than the idle deadline while allowing for CI scheduling delays.
            for i in 0..20u64 {
                thread::sleep(Duration::from_millis(50));
                send(
                    &mut out,
                    json!({"v":1,"id":id,"event":"progress","filesDone":i,"filesTotal":0,"bytesDone":0,"bytesTotal":0}),
                );
            }
            send(&mut out, json!({"v":1,"id":id,"ok":true,"result":{"files":0,"dirs":0,"bytes":0}}));
        });
        let mut seen = 0;
        let _: TreeResult = client
            .call(RequestOp::ImportTree { handle: "h", source_root: "/s" }, None, &mut |_| {
                seen += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(seen, 20);
        worker.join().unwrap();
    }

    #[test]
    fn event_handler_error_breaks_client() {
        let (mut client, worker) = harness(fast(), |mut lines, mut out| {
            let req = lines.next_json().unwrap();
            send(&mut out, json!({"v":1,"id":req["id"],"event":"entry","path":"a","kind":"dir"}));
        });
        let err = client
            .call::<TreeResult>(
                RequestOp::ListTree { handle: "h", hashes: false, skip_damaged: false },
                None,
                &mut |_| Err(LwError::internal("bad entry")),
            )
            .unwrap_err();
        assert_eq!(err.message, "bad entry");
        assert_eq!(client.state(), ClientState::Broken);
        worker.join().unwrap();
    }

    #[test]
    fn close_writer_gives_worker_eof() {
        let (mut client, worker) = harness(fast(), |mut lines, _out| {
            assert!(lines.next_json().is_none());
        });
        client.close_writer();
        assert_eq!(client.state(), ClientState::Exited);
        worker.join().unwrap();
    }

    #[test]
    fn reader_drains_after_oversize_line() {
        // The reader thread must keep consuming after losing framing, so a worker writing
        // a lot more output never blocks.
        let (mut w, r) = pipe();
        let (tx, rx) = mpsc::sync_channel(1);
        let reader: ChanReader = r;
        let t = thread::spawn(move || reader_loop(BufReader::new(reader), tx));
        let mut big = vec![b'x'; MAX_LINE_BYTES + 10];
        big.push(b'\n');
        w.write_all(&big).unwrap();
        for _ in 0..100 {
            w.write_all(b"{}\n").unwrap();
        }
        drop(w);
        assert!(matches!(rx.recv().unwrap(), LineMsg::TooLong));
        t.join().unwrap();
    }
}
