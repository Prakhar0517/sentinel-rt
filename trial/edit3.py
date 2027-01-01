p='/home/claude/sentinel-rt/crates/checkup/src/lib.rs'
s=open(p).read()
s=s.replace("mod collect;\nmod facts;\n","mod collect;\nmod facts;\npub mod lifecycle;\npub mod sddl;\n")
open(p,'w').write(s)
