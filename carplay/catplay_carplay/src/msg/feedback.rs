use crate::msg::StreamFeedback;
use catplay_plist::plist_struct;

plist_struct! {
    pub struct FeedbackPayload {
        #[serde(default)]
        pub streams: Vec<StreamFeedback>,
    }
}

impl FeedbackPayload {
    pub fn new(streams: &[StreamFeedback]) -> Self {
        Self { streams: streams.into() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::msg::StreamType;
    use catplay_plist::{Dictionary, PlistSerializable, Value};

    #[test]
    fn feedback_accepts_implicit_and_explicit_stream_ids() {
        let mut stream = Dictionary::new();
        stream.insert("type".into(), 102_i64.into());
        stream.insert("sampleTime".into(), 48000_i64.into());
        let implicit = Value::Dictionary(stream.clone());
        stream.insert("streamConnectionID".into(), (-1_i64).into());
        let mut body = Dictionary::new();
        body.insert("streams".into(), Value::Array(vec![implicit, Value::Dictionary(stream)]));
        let bytes = Value::Dictionary(body).pencode().unwrap();
        let feedback = FeedbackPayload::pdecode(&bytes).unwrap();
        assert_eq!(feedback.streams.len(), 2);
        assert_eq!(feedback.streams[0].stream_type, StreamType::MainHighAudio);
        assert_eq!(feedback.streams[0].sample_time, Some(48000));
        assert_eq!(feedback.streams[0].stream_connection_id, 0);
        assert_eq!(feedback.streams[1].stream_connection_id, u64::MAX);
    }
}
