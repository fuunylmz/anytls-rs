use crate::padding::PaddingFactory;
use crate::protocol::{
    self, Frame, CMD_FIN, CMD_HEART_REQUEST, CMD_HEART_RESPONSE, CMD_PSH, CMD_SERVER_SETTINGS,
    CMD_SETTINGS, CMD_SYN, CMD_SYN_ACK, CMD_WASTE, HEADER_SIZE,
};
use anyhow::{anyhow, Result};
use bytes::{Bytes, BytesMut};
use futures::ready;
use futures::Sink;
use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, Mutex, RwLock};
use tokio_util::sync::PollSender;
use tracing::error;

pub struct Session {
    streams: Arc<RwLock<HashMap<u32, mpsc::Sender<Result<Bytes>>>>>,
    write_tx: mpsc::Sender<Frame>,
    next_stream_id: AtomicU32,
    accept_rx: Mutex<mpsc::Receiver<Stream>>,
}

impl Session {
    pub async fn new<T>(
        transport: T,
        is_client: bool,
        padding_factory: Arc<RwLock<PaddingFactory>>,
    ) -> Self
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (write_tx, mut write_rx) = mpsc::channel::<Frame>(1024);
        let streams: Arc<RwLock<HashMap<u32, mpsc::Sender<Result<Bytes>>>>> =
            Arc::new(RwLock::new(HashMap::new()));

        let (accept_tx, accept_rx) = mpsc::channel(100);
        let (mut reader, mut writer) = tokio::io::split(transport);

        // Write Loop
        let padding_factory_clone = padding_factory.clone();
        tokio::spawn(async move {
            let mut packet_counter: u32 = 0;
            let mut buffer = BytesMut::new();

            loop {
                let frame = if buffer.is_empty() {
                    match write_rx.recv().await {
                        Some(f) => f,
                        None => break,
                    }
                } else {
                    match write_rx.try_recv() {
                        Ok(f) => f,
                        Err(mpsc::error::TryRecvError::Empty) => {
                             Frame::new(CMD_WASTE, 0, Bytes::new())
                        }
                        Err(_) => break,
                    }
                };

                if frame.cmd != CMD_WASTE || !frame.data.is_empty() {
                     frame.encode(&mut buffer);
                }

                while let Ok(f) = write_rx.try_recv() {
                    f.encode(&mut buffer);
                    if buffer.len() > 65536 { break; }
                }

                let pf = padding_factory_clone.read().await;

                if packet_counter >= pf.stop {
                    if !buffer.is_empty() {
                        if let Err(e) = writer.write_all(&buffer).await {
                            error!("Write error: {}", e);
                            break;
                        }
                        buffer.clear();
                    }
                    packet_counter = packet_counter.wrapping_add(1);
                } else {
                    let sizes = pf.generate_record_payload_sizes(packet_counter);
                    for size_req in sizes {
                        if buffer.is_empty() && size_req == crate::padding::CHECK_MARK {
                             break;
                        }
                        if size_req == crate::padding::CHECK_MARK {
                            continue;
                        }

                        let l = size_req as usize;
                        let remain_len = buffer.len();

                        if remain_len >= l {
                            let chunk = buffer.split_to(l);
                            if let Err(e) = writer.write_all(&chunk).await {
                                error!("Write error: {}", e);
                                return;
                            }
                        } else if remain_len > 0 {
                            let padding_len_needed = l as isize - remain_len as isize - HEADER_SIZE as isize;
                            let mut chunk = buffer.split_to(remain_len);
                            if padding_len_needed > 0 {
                                let waste_frame = Frame::new(CMD_WASTE, 0, Bytes::from(vec![0u8; padding_len_needed as usize]));
                                waste_frame.encode(&mut chunk);
                            }
                            if let Err(e) = writer.write_all(&chunk).await {
                                error!("Write error: {}", e);
                                return;
                            }
                        } else {
                             let waste_data_len = l;
                             let mut chunk = BytesMut::with_capacity(HEADER_SIZE + waste_data_len);
                             let waste_frame = Frame::new(CMD_WASTE, 0, Bytes::from(vec![0u8; waste_data_len]));
                             waste_frame.encode(&mut chunk);
                             if let Err(e) = writer.write_all(&chunk).await {
                                error!("Write error: {}", e);
                                return;
                             }
                        }
                    }
                    packet_counter = packet_counter.wrapping_add(1);
                }

                if let Err(e) = writer.flush().await {
                     error!("Flush error: {}", e);
                     break;
                }
            }
        });

        // Read Loop
        let streams_read = streams.clone();
        let write_tx_clone = write_tx.clone();
        tokio::spawn(async move {
            let mut buf = BytesMut::with_capacity(4096);
            loop {
                while buf.len() < HEADER_SIZE {
                    let mut temp = [0u8; 4096];
                    match reader.read(&mut temp).await {
                        Ok(0) => return,
                        Ok(n) => buf.extend_from_slice(&temp[..n]),
                        Err(e) => {
                            error!("Read error: {}", e);
                            return;
                        }
                    }
                }

                let (cmd, sid, len) = match protocol::decode_header(&buf) {
                    Some(val) => val,
                    None => continue,
                };

                let frame_len = HEADER_SIZE + len as usize;
                while buf.len() < frame_len {
                    let mut temp = vec![0u8; 4096];
                     match reader.read(&mut temp).await {
                        Ok(0) => return,
                        Ok(n) => buf.extend_from_slice(&temp[..n]),
                        Err(e) => {
                            error!("Read error: {}", e);
                            return;
                        }
                    }
                }

                let frame_data = buf.split_to(frame_len).freeze();
                let data_slice = frame_data.slice(HEADER_SIZE..);

                match cmd {
                    CMD_WASTE => {}
                    CMD_PSH => {
                        let streams = streams_read.read().await;
                        if let Some(tx) = streams.get(&sid) {
                            let _ = tx.send(Ok(data_slice)).await;
                        }
                    }
                    CMD_SYN => {
                        if !is_client {
                           let (tx, rx) = mpsc::channel(100);
                           {
                               let mut streams = streams_read.write().await;
                               streams.insert(sid, tx);
                           }
                           let stream = Stream {
                               sid,
                               rx,
                               tx: PollSender::new(write_tx_clone.clone()),
                               buffer: Bytes::new(),
                           };
                           let _ = accept_tx.send(stream).await;

                           let _ = write_tx_clone.send(Frame::new(CMD_SYN_ACK, sid, Bytes::new())).await;
                        }
                    }
                    CMD_FIN => {
                         let streams = streams_read.read().await;
                         if let Some(tx) = streams.get(&sid) {
                             let _ = tx.send(Err(anyhow!("Stream closed"))).await;
                         }
                    }
                    CMD_HEART_REQUEST => {
                         let _ = write_tx_clone.send(Frame::new(CMD_HEART_RESPONSE, sid, Bytes::new())).await;
                    }
                    CMD_SETTINGS => {
                         if !is_client {
                             let _ = write_tx_clone.send(Frame::new(CMD_SERVER_SETTINGS, 0, Bytes::from("v=2"))).await;
                         }
                    }
                    _ => {}
                }
            }
        });

        if is_client {
             let pf = padding_factory.read().await;
             let settings = format!("v=2\nclient=anytls-rs/0.1.0\npadding-md5={}", pf.md5);
             let _ = write_tx.send(Frame::new(CMD_SETTINGS, 0, Bytes::from(settings))).await;
        }

        Self {
            streams,
            write_tx,
            next_stream_id: AtomicU32::new(if is_client { 1 } else { 0 }),
            accept_rx: Mutex::new(accept_rx),
        }
    }

    pub async fn create_stream(&self) -> Result<Stream> {
        let sid = self.next_stream_id.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = mpsc::channel(100);

        {
            let mut streams = self.streams.write().await;
            streams.insert(sid, tx);
        }

        let frame = Frame::new(CMD_SYN, sid, Bytes::new());
        self.write_tx.send(frame).await.map_err(|_| anyhow!("Session closed"))?;

        Ok(Stream {
            sid,
            rx,
            tx: PollSender::new(self.write_tx.clone()),
            buffer: Bytes::new(),
        })
    }

    pub async fn accept_stream(&self) -> Option<Stream> {
        self.accept_rx.lock().await.recv().await
    }
}

pub struct Stream {
    sid: u32,
    rx: mpsc::Receiver<Result<Bytes>>,
    tx: PollSender<Frame>,
    buffer: Bytes,
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.buffer.is_empty() {
                let to_read = std::cmp::min(buf.remaining(), self.buffer.len());
                let data = self.buffer.split_to(to_read);
                buf.put_slice(&data);
                return Poll::Ready(Ok(()));
            }

            match ready!(self.rx.poll_recv(cx)) {
                Some(Ok(data)) => {
                    self.buffer = data;
                }
                Some(Err(e)) => return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionAborted, e))),
                None => return Poll::Ready(Ok(())), // EOF
            }
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(Pin::new(&mut self.tx).poll_ready(cx)).map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "Session closed"))?;

        let bytes = Bytes::copy_from_slice(buf);
        let len = bytes.len();
        let frame = Frame::new(CMD_PSH, self.sid, bytes);

        Pin::new(&mut self.tx).start_send(frame).map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "Session closed"))?;

        Poll::Ready(Ok(len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tx).poll_flush(cx).map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "Session closed"))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match ready!(Pin::new(&mut self.tx).poll_ready(cx)) {
            Ok(_) => {
                let frame = Frame::new(CMD_FIN, self.sid, Bytes::new());
                let _ = Pin::new(&mut self.tx).start_send(frame);
                Pin::new(&mut self.tx).poll_flush(cx).map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "Session closed"))
            }
            Err(_) => Poll::Ready(Ok(())),
        }
    }
}
