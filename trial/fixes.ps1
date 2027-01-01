# Applies every fix of a check-up, looks again, takes everything back, and looks again.
param($exe)
$ErrorActionPreference = 'Continue'
function Look($name) {
    & $exe --state C:\Fix\state checkup --days 2 --folder C:\Fix 2>$null | Out-Null
    $last = Get-ChildItem C:\Fix\checkups -Directory | Sort-Object CreationTime | Select-Object -Last 1
    Copy-Item "$($last.FullName)\checkup.json" "fix-$name.json"
    $last.Name
}
function Do-It($id, $what, $lines) {
    foreach ($line in $lines) {
        $Error.Clear(); $global:LASTEXITCODE = 0
        try { $said = Invoke-Expression $line 2>&1 | Out-String } catch { $said = "THREW $_" }
        if ($Error.Count -or $global:LASTEXITCODE -ne 0 -or $said -match '^THREW') {
            "PROBLEM $id $what exit=$global:LASTEXITCODE`n  $line`n  $($said.Trim())`n  $($Error | Select-Object -First 1)"
        } else { "ok $id $what" }
    }
}
$first = Look 'before'
$found = (Get-Content -Raw -Encoding UTF8 fix-before.json | ConvertFrom-Json).findings | Where-Object { $_.fix }
"$(@($found).Count) findings with a fix: $($found.id -join ' ')"
foreach ($f in $found) { Do-It $f.id 'fix' $f.fix.run }
Look 'after' | Out-Null
$back = @($found); [array]::Reverse($back)
foreach ($f in $back) { if ($f.fix.undo) { Do-It $f.id 'undo' $f.fix.undo } else { "no undo $($f.id)" } }
$last = Look 'undone'
"---- compare $first with $last"
& $exe --state C:\Fix\state compare $first $last --folder C:\Fix
exit 0
