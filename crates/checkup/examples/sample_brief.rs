//! Prints what an AI sees of the made-up server.
use sentinel_checkup::{
    Checkup, brief, compare,
    mask::{Mask, Names},
    sample,
};

fn main() {
    let Some((before, now)) = sample() else { return eprintln!("the sample is broken") };
    let changes = compare(&before, &now);
    let mut names = Names::default();
    let mut mask = Mask::new(&now, &mut names);
    println!("{}", brief(&Checkup::new(now), Some(&changes), &mut mask));
    for (stand_in, name) in names.all() {
        eprintln!("{stand_in} = {name}");
    }
}
