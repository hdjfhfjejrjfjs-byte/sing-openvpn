/// Headroom-capable packet buffer equivalent to `github.com/sagernet/sing/common/buf.Buffer`.
///
/// Preserves configurable writable front headroom (`start()`) and rear capacity so callers can
/// prepend headers in-place via [`PacketBuffer::extend_header`] without reallocating.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketBuffer {
    data: Vec<u8>,
    start: usize,
    end: usize,
}

impl PacketBuffer {
    pub const UDP_BUFFER_SIZE: usize = 65535;

    pub fn new() -> Self {
        Self {
            data: Vec::new(),
            start: 0,
            end: 0,
        }
    }

    pub fn new_size(capacity: usize) -> Self {
        Self {
            data: vec![0u8; capacity],
            start: 0,
            end: 0,
        }
    }

    pub fn from_slice(payload: &[u8]) -> Self {
        Self {
            data: payload.to_vec(),
            start: 0,
            end: payload.len(),
        }
    }

    pub fn from_vec(payload: Vec<u8>) -> Self {
        let end = payload.len();
        Self {
            data: payload,
            start: 0,
            end,
        }
    }

    pub fn with_headroom(headroom: usize, payload: &[u8]) -> Self {
        let total = headroom + payload.len();
        let mut data = vec![0u8; total];
        data[headroom..total].copy_from_slice(payload);
        Self {
            data,
            start: headroom,
            end: total,
        }
    }

    pub fn with_front_and_rear(front: usize, payload: &[u8], rear: usize) -> Self {
        let total = front + payload.len() + rear;
        let mut data = vec![0u8; total];
        data[front..front + payload.len()].copy_from_slice(payload);
        Self {
            data,
            start: front,
            end: front + payload.len(),
        }
    }

    pub fn resize(&mut self, start: usize, len: usize) {
        let needed = start + len;
        if self.data.len() < needed {
            self.data.resize(needed, 0);
        }
        self.start = start;
        self.end = needed;
    }

    pub fn start(&self) -> usize {
        self.start
    }

    pub fn end(&self) -> usize {
        self.end
    }

    pub fn capacity(&self) -> usize {
        self.data.len()
    }

    pub fn free_len(&self) -> usize {
        self.data.len().saturating_sub(self.end)
    }

    pub fn len(&self) -> usize {
        self.end - self.start
    }

    pub fn is_empty(&self) -> bool {
        self.end == self.start
    }

    pub fn bytes(&self) -> &[u8] {
        &self.data[self.start..self.end]
    }

    pub fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.data[self.start..self.end]
    }

    /// Prepends `n` writable bytes before `start()`, decrementing `start()` by `n`.
    /// Panics if `start() < n` (matching `buf.Buffer.ExtendHeader`).
    pub fn extend_header(&mut self, n: usize) -> &mut [u8] {
        assert!(
            self.start >= n,
            "PacketBuffer::extend_header underflow: start={} < n={}",
            self.start,
            n
        );
        self.start -= n;
        &mut self.data[self.start..self.start + n]
    }

    /// Appends `n` writable bytes at `end()`, growing the backing buffer if needed.
    pub fn extend(&mut self, n: usize) -> &mut [u8] {
        let new_end = self.end + n;
        if self.data.len() < new_end {
            self.data.resize(new_end, 0);
        }
        let old_end = self.end;
        self.end = new_end;
        &mut self.data[old_end..new_end]
    }

    pub fn write_slice(&mut self, src: &[u8]) {
        let dst = self.extend(src.len());
        dst.copy_from_slice(src);
    }

    pub fn advance(&mut self, n: usize) {
        assert!(self.len() >= n, "PacketBuffer::advance past end");
        self.start += n;
    }

    pub fn truncate(&mut self, len: usize) {
        assert!(len <= self.len(), "PacketBuffer::truncate beyond len");
        self.end = self.start + len;
    }

    pub fn into_vec(self) -> Vec<u8> {
        if self.start == 0 && self.end == self.data.len() {
            self.data
        } else {
            self.data[self.start..self.end].to_vec()
        }
    }

    pub fn release(&mut self) {
        self.start = 0;
        self.end = 0;
    }
}

impl Default for PacketBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl AsRef<[u8]> for PacketBuffer {
    fn as_ref(&self) -> &[u8] {
        self.bytes()
    }
}
