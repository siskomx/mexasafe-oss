//! CTAPHID framing for 64-byte HID packets with a Windows report-ID byte.

use zeroize::Zeroizing;

pub const REPORT_BYTES: usize = 65;
const INIT_HEADER: usize = 8;
const CONT_HEADER: usize = 6;
const INIT_DATA: usize = REPORT_BYTES - INIT_HEADER;
const CONT_DATA: usize = REPORT_BYTES - CONT_HEADER;
pub const MAX_MESSAGE_BYTES: usize = INIT_DATA + 128 * CONT_DATA;
const KEEPALIVE: u8 = 0xbb;
const DEVICE_ERROR: u8 = 0xbf;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Channel(u32);

impl Channel {
    pub const BROADCAST: Self = Self(u32::MAX);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Command {
    Init,
    Cbor,
    Cancel,
}

impl Command {
    fn tag(self) -> u8 {
        match self {
            Self::Init => 0x86,
            Self::Cbor => 0x90,
            Self::Cancel => 0x91,
        }
    }

    fn check_channel(self, channel: Channel) -> Result<(), Error> {
        if channel.0 == 0 || (channel == Channel::BROADCAST && self != Self::Init) {
            return Err(Error::InvalidChannel);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidChannel,
    InvalidLength,
    InvalidReportId,
    UnexpectedPacket,
    WrongSequence,
    Complete,
    InvalidInit,
    Device(u8),
}

pub struct Reports<'a> {
    channel: Channel,
    command: Command,
    message: &'a [u8],
    initial: bool,
    offset: usize,
    sequence: u8,
}

impl<'a> Reports<'a> {
    pub fn new(channel: Channel, command: Command, message: &'a [u8]) -> Result<Self, Error> {
        command.check_channel(channel)?;
        let valid = match command {
            Command::Init => message.len() == 8,
            Command::Cbor => (1..=MAX_MESSAGE_BYTES).contains(&message.len()),
            Command::Cancel => message.is_empty(),
        };
        if !valid {
            return Err(Error::InvalidLength);
        }
        Ok(Self {
            channel,
            command,
            message,
            initial: true,
            offset: 0,
            sequence: 0,
        })
    }
}

impl Iterator for Reports<'_> {
    type Item = Zeroizing<[u8; REPORT_BYTES]>;

    fn next(&mut self) -> Option<Self::Item> {
        if !self.initial && self.offset == self.message.len() {
            return None;
        }
        let mut report = Zeroizing::new([0; REPORT_BYTES]);
        report[1..5].copy_from_slice(&self.channel.0.to_be_bytes());
        let header = if self.initial {
            self.initial = false;
            report[5] = self.command.tag();
            report[6..8].copy_from_slice(&(self.message.len() as u16).to_be_bytes());
            INIT_HEADER
        } else {
            report[5] = self.sequence;
            self.sequence += 1;
            CONT_HEADER
        };
        let count = (REPORT_BYTES - header).min(self.message.len() - self.offset);
        report[header..header + count]
            .copy_from_slice(&self.message[self.offset..self.offset + count]);
        self.offset += count;
        Some(report)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Progress {
    OtherChannel,
    Pending,
    Processing,
    WaitingForTouch,
    Complete,
}

/// Reassembles one reply. The caller supplies a bounded zeroizing buffer.
/// A framing error ends the transaction and the receiver must be dropped.
pub struct Receiver<'a> {
    channel: Channel,
    command: Command,
    output: &'a mut [u8],
    length: Option<usize>,
    used: usize,
    sequence: u8,
}

impl<'a> Receiver<'a> {
    pub fn new(channel: Channel, command: Command, output: &'a mut [u8]) -> Result<Self, Error> {
        command.check_channel(channel)?;
        if command == Command::Cancel {
            return Err(Error::UnexpectedPacket);
        }
        Ok(Self {
            channel,
            command,
            output,
            length: None,
            used: 0,
            sequence: 0,
        })
    }

    pub fn push(&mut self, report: &[u8; REPORT_BYTES]) -> Result<Progress, Error> {
        if self.length == Some(self.used) {
            return Err(Error::Complete);
        }
        if report[0] != 0 {
            return Err(Error::InvalidReportId);
        }
        if report[1..5] != self.channel.0.to_be_bytes() {
            return Ok(Progress::OtherChannel);
        }
        let tag = report[5];
        if let Some(length) = self.length {
            if tag != self.sequence || self.sequence >= 128 {
                return Err(Error::WrongSequence);
            }
            self.sequence += 1;
            return Ok(self.append(length, &report[CONT_HEADER..]));
        }

        let length = usize::from(u16::from_be_bytes([report[6], report[7]]));
        if tag == DEVICE_ERROR && length == 1 {
            return Err(Error::Device(report[INIT_HEADER]));
        }
        if tag == KEEPALIVE && self.command == Command::Cbor && length == 1 {
            return match report[INIT_HEADER] {
                1 => Ok(Progress::Processing),
                2 => Ok(Progress::WaitingForTouch),
                _ => Err(Error::UnexpectedPacket),
            };
        }
        if tag != self.command.tag() {
            return Err(Error::UnexpectedPacket);
        }
        if length == 0 || length > MAX_MESSAGE_BYTES || length > self.output.len() {
            return Err(Error::InvalidLength);
        }
        self.length = Some(length);
        Ok(self.append(length, &report[INIT_HEADER..]))
    }

    pub fn payload(&self) -> Option<&[u8]> {
        (self.length == Some(self.used)).then(|| &self.output[..self.used])
    }

    fn append(&mut self, length: usize, packet: &[u8]) -> Progress {
        let count = (length - self.used).min(packet.len());
        self.output[self.used..self.used + count].copy_from_slice(&packet[..count]);
        self.used += count;
        if self.used == length {
            Progress::Complete
        } else {
            Progress::Pending
        }
    }
}

/// Verify the echoed INIT nonce and select a non-reserved CTAP2 channel.
pub fn initialized_channel(nonce: &[u8; 8], payload: &[u8]) -> Result<Channel, Error> {
    let [
        echo @ ..,
        a,
        b,
        c,
        d,
        version,
        _major,
        _minor,
        _patch,
        capabilities,
    ] = payload
    else {
        return Err(Error::InvalidInit);
    };
    if echo != nonce || *version != 2 || capabilities & 0x04 == 0 {
        return Err(Error::InvalidInit);
    }
    let channel = Channel(u32::from_be_bytes([*a, *b, *c, *d]));
    Command::Cbor.check_channel(channel)?;
    Ok(channel)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHANNEL: Channel = Channel(0x0102_0304);

    #[test]
    fn maximum_message_round_trips_with_all_128_continuations() {
        let message: Vec<u8> = (0..MAX_MESSAGE_BYTES).map(|index| index as u8).collect();
        let mut output = Zeroizing::new(vec![0; MAX_MESSAGE_BYTES]);
        let mut receiver = Receiver::new(CHANNEL, Command::Cbor, &mut output).unwrap();
        let reports: Vec<_> = Reports::new(CHANNEL, Command::Cbor, &message)
            .unwrap()
            .collect();
        assert_eq!(reports.len(), 129);
        assert_eq!(&reports[0][..8], &[0, 1, 2, 3, 4, 0x90, 0x1d, 0xb9]);
        assert_eq!(reports[128][5], 127);
        for (index, report) in reports.iter().enumerate() {
            let expected = if index == 128 {
                Progress::Complete
            } else {
                Progress::Pending
            };
            assert_eq!(receiver.push(report), Ok(expected));
        }
        assert_eq!(receiver.payload(), Some(message.as_slice()));
        assert!(matches!(
            Reports::new(CHANNEL, Command::Cbor, &[0; MAX_MESSAGE_BYTES + 1]),
            Err(Error::InvalidLength)
        ));
    }

    #[test]
    fn reassembly_rejects_wrong_sequence_report_id_and_oversize() {
        let message = [0; 58];
        let mut reports = Reports::new(CHANNEL, Command::Cbor, &message).unwrap();
        let first = reports.next().unwrap();
        let mut second = reports.next().unwrap();
        let mut short = [0; 57];
        assert_eq!(
            Receiver::new(CHANNEL, Command::Cbor, &mut short)
                .unwrap()
                .push(&first),
            Err(Error::InvalidLength)
        );
        let mut output = [0; 58];
        let mut receiver = Receiver::new(CHANNEL, Command::Cbor, &mut output).unwrap();
        second[0] = 1;
        assert_eq!(receiver.push(&second), Err(Error::InvalidReportId));
        let mut receiver = Receiver::new(CHANNEL, Command::Cbor, &mut output).unwrap();
        assert_eq!(receiver.push(&first), Ok(Progress::Pending));
        second[0] = 0;
        second[5] = 1;
        assert_eq!(receiver.push(&second), Err(Error::WrongSequence));
    }

    #[test]
    fn channel_and_status_frames_are_checked_independently_of_payload() {
        let mut output = [0; 8];
        let mut receiver = Receiver::new(CHANNEL, Command::Cbor, &mut output).unwrap();
        let mut report = [0; REPORT_BYTES];
        report[1..5].copy_from_slice(&9u32.to_be_bytes());
        assert_eq!(receiver.push(&report), Ok(Progress::OtherChannel));
        report[1..5].copy_from_slice(&CHANNEL.0.to_be_bytes());
        report[5..9].copy_from_slice(&[KEEPALIVE, 0, 1, 2]);
        assert_eq!(receiver.push(&report), Ok(Progress::WaitingForTouch));
        assert!(receiver.payload().is_none());
        report[5] = DEVICE_ERROR;
        assert_eq!(receiver.push(&report), Err(Error::Device(2)));
    }

    #[test]
    fn initialization_checks_echo_capabilities_and_reserved_channels() {
        let nonce = [42; 8];
        let mut payload = [0; 17];
        payload[..8].copy_from_slice(&nonce);
        payload[8..12].copy_from_slice(&CHANNEL.0.to_be_bytes());
        payload[12] = 2;
        payload[16] = 4;
        assert_eq!(initialized_channel(&nonce, &payload), Ok(CHANNEL));
        assert_eq!(
            initialized_channel(&[43; 8], &payload),
            Err(Error::InvalidInit)
        );
        payload[8..12].fill(255);
        assert_eq!(
            initialized_channel(&nonce, &payload),
            Err(Error::InvalidChannel)
        );
        assert!(Reports::new(Channel::BROADCAST, Command::Cbor, &[1]).is_err());
        assert_eq!(
            Reports::new(CHANNEL, Command::Cancel, &[]).unwrap().count(),
            1
        );
    }
}
