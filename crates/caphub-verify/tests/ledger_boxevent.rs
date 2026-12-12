//! Box-record envelope fields against pb-ledger's Go (event.FormatTime, event.KeyedULID with the
//! box.record event-id key; reference values from pb-ledger 99a1084, generated with its own code).

use caphub_verify::ledger::boxevent::{box_event_id, format_time_ms};

#[test]
fn spec_formats_49_5_box_event_time_and_id_match_pb_ledger() {
    let cases = [
        (
            1796600000000i64,
            "box",
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            "2026-12-06T23:33:20Z",
            "01M96V8VG0SH8SDT3XQD2BN1PJ",
        ),
        (
            1796600000123,
            "tenant:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100",
            "2026-12-06T23:33:20.123Z",
            "01M96V8VKVT52J1M6W5K69KE0M",
        ),
        (
            1796600000120,
            "identity:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "2026-12-06T23:33:20.12Z",
            "01M96V8VKR0XSYXCM5SC6KDJSW",
        ),
        (
            0,
            "box",
            "1111111111111111111111111111111111111111111111111111111111111111",
            "1970-01-01T00:00:00Z",
            "00000000004YMZDPSAX7QPZ1SM",
        ),
        (
            253402300799999,
            "box",
            "2222222222222222222222222222222222222222222222222222222222222222",
            "9999-12-31T23:59:59.999Z",
            "76EZ91ZPZZ0SMG3DD7EG54NZR8",
        ),
    ];
    for (at, stream, hash, time, id) in cases {
        assert_eq!(format_time_ms(at).as_deref(), Some(time), "{at}");
        assert_eq!(box_event_id(at as u64, stream, hash), id, "{at} {stream}");
    }
    // Outside RFC 3339's four-digit years: no time, so never equal to a served occurred_at.
    assert_eq!(format_time_ms(-1), None);
    assert_eq!(format_time_ms(253402300800000), None);
    // Leap day and a century non-leap year boundary.
    assert_eq!(
        format_time_ms(951782400000).as_deref(),
        Some("2000-02-29T00:00:00Z")
    );
    assert_eq!(
        format_time_ms(4107542400000).as_deref(),
        Some("2100-03-01T00:00:00Z")
    );
}
