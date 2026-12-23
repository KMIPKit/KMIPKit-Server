//! One connection with a plugin, and one call on it.
//!
//! A connection is made once and never makes itself again: what comes after
//! it is lost is for [`Remote`](crate::remote::Remote) to decide, because
//! a new one is a plugin nobody has greeted.

use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Instant;

use hyper::body::Incoming;
use hyper::client::conn::http2::{SendRequest, handshake};
use hyper::http::Uri;
use hyper::http::uri::PathAndQuery;
use hyper_util::rt::{TokioExecutor, TokioIo};
use kmipkit_plugin_grpc::{Reply, bounded};
use prost::Message;
use prost::bytes::Buf;
use tokio::task::JoinHandle;
use tonic::body::Body;
use tonic::client::Grpc;
use tonic::codec::{Codec, DecodeBuf, Decoder, EncodeBuf, Encoder};
use tonic::{Request, Status};
use tower_service::Service;

use crate::line;
use crate::socket::Socket;

/// Why a call has no answer.
#[derive(Debug)]
pub(crate) enum Failed {
    /// Nothing left this process: the plugin did nothing.
    NotSent(String),
    /// It left, or part of it, and no answer that can be read came by the
    /// deadline: nobody knows what the plugin did.
    NoAnswer(String),
}

/// A connection with a plugin. Dropping it closes the socket.
pub(crate) struct Connection {
    /// Its number, which no other connection of this process has.
    pub(crate) number: u64,
    sender: SendRequest<Body>,
    driver: JoinHandle<()>,
}

impl Drop for Connection {
    fn drop(&mut self) {
        // It would wait for a plugin that hangs to read what is left.
        self.driver.abort();
    }
}

impl Connection {
    /// Connects to the plugin. Nobody has greeted it yet.
    pub(crate) async fn new(socket: &Socket, number: u64) -> Result<Connection, String> {
        let stream = TokioIo::new(socket.connect().await?);
        let (sender, driver) = handshake(TokioExecutor::new(), stream)
            .await
            .map_err(|error| format!("the plugin does not speak HTTP/2: {error}"))?;
        let driver = tokio::spawn(async move {
            if let Err(error) = driver.await {
                log::debug!("the connection {number} with the plugin: {error}");
            }
        });
        Ok(Connection {
            number,
            sender,
            driver,
        })
    }

    /// Whether the other end is gone.
    pub(crate) fn is_closed(&self) -> bool {
        self.sender.is_closed()
    }

    /// One call, cut at `deadline`. An answer of more than `largest` bytes
    /// is refused before it is received, and one with too many entries
    /// before it is read.
    pub(crate) async fn call<Q, R>(
        &self,
        path: &'static str,
        request: Q,
        largest: u32,
        deadline: Instant,
    ) -> Result<R, Failed>
    where
        Q: Message + 'static,
        R: Reply + 'static,
    {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Failed::NotSent("the deadline had passed".to_owned()));
        }
        // The name a gRPC client gives a Unix socket. Nobody resolves it.
        let origin = Uri::from_static("http://localhost");
        let mut grpc = Grpc::with_origin(Sender(self.sender.clone()), origin)
            .max_decoding_message_size(largest as usize);
        grpc.ready()
            .await
            .map_err(|error| Failed::NotSent(format!("the connection was lost: {error}")))?;
        let mut request = Request::new(request);
        // For the channel. That of the call is in the message.
        request.set_timeout(left);
        let path = PathAndQuery::from_static(path);
        let answer = grpc.unary(request, path, Messages(PhantomData));
        match tokio::time::timeout_at(deadline.into(), answer).await {
            Ok(Ok(answer)) => Ok(answer.into_inner()),
            Ok(Err(status)) => {
                let said = line(status.message());
                Err(Failed::NoAnswer(format!("{:?}: {said}", status.code())))
            }
            Err(_) => Err(Failed::NoAnswer("no answer before the deadline".to_owned())),
        }
    }
}

/// The connection, as `tonic` asks for it.
struct Sender(SendRequest<Body>);

impl Service<hyper::Request<Body>> for Sender {
    type Response = hyper::Response<Incoming>;
    type Error = hyper::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, context: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.0.poll_ready(context)
    }

    fn call(&mut self, request: hyper::Request<Body>) -> Self::Future {
        Box::pin(self.0.send_request(request))
    }
}

/// How a request is written, and its answer read.
struct Messages<Q, R>(PhantomData<(Q, R)>);

impl<Q: Message + 'static, R: Reply + 'static> Codec for Messages<Q, R> {
    type Encode = Q;
    type Decode = R;
    type Encoder = Self;
    type Decoder = Self;

    fn encoder(&mut self) -> Self {
        Messages(PhantomData)
    }
    fn decoder(&mut self) -> Self {
        Messages(PhantomData)
    }
}

impl<Q: Message, R> Encoder for Messages<Q, R> {
    type Item = Q;
    type Error = Status;

    fn encode(&mut self, request: Q, buffer: &mut EncodeBuf<'_>) -> Result<(), Status> {
        let written = request.encode(buffer);
        written.map_err(|error| Status::internal(error.to_string()))
    }
}

impl<Q, R: Reply> Decoder for Messages<Q, R> {
    type Item = R;
    type Error = Status;

    fn decode(&mut self, buffer: &mut DecodeBuf<'_>) -> Result<Option<R>, Status> {
        let answer = buffer.copy_to_bytes(buffer.remaining());
        bounded::<R>(&answer).map_err(|error| Status::internal(error.to_string()))?;
        let read = R::decode(answer);
        // Its text names a field, and quotes nothing of the message.
        read.map(Some)
            .map_err(|error| Status::internal(error.to_string()))
    }
}
