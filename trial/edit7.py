p='/home/claude/sentinel-rt/crates/checkup/src/events/read.rs'
s=open(p).read()
s=s.replace('''    /// The first day of the counts by day.
    pub first_day: Date,
''','''    /// The first day of the counts by day.
    pub first_day: Date,
    /// How far this computer's clock was from UTC, so that times can be shown
    /// as they were there, wherever the result is read.
    pub offset_secs: i32,
''')
s=s.replace('''        first_day: zone.to_datetime(since).date(),
        logs: all,''','''        first_day: zone.to_datetime(since).date(),
        offset_secs: zone.to_offset(until).seconds(),
        logs: all,''')
s=s.replace('''    pub fn total(&self) -> u64 {''','''    /// A moment as the clock on that computer showed it: `20 Dec 2026, 14:03`.
    pub fn local(&self, moment: Timestamp) -> String {
        let offset = jiff::tz::Offset::from_seconds(self.offset_secs).unwrap_or(jiff::tz::Offset::UTC);
        offset.to_datetime(moment).strftime("%-d %b %Y, %H:%M").to_string()
    }

    pub fn total(&self) -> u64 {''')
open(p,'w').write(s)
