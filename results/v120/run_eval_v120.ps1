# Paired v1.16/v1.19/v1.20 evaluation driver (resumable).
# Logs are NOT truncated: run_experiment.py reads from byte offsets captured at run start.
$ErrorActionPreference = 'Continue'
$env:PYTHONUTF8 = '1'
Remove-Item Env:CRS_BACKEND -ErrorAction SilentlyContinue

$idsPath = 'results/v120/run_ids.json'
$runs = [ordered]@{ 'new_v116_direct' = '20261225T012546Z-4399c965' }
if (Test-Path $idsPath) {
    $prev = Get-Content $idsPath -Raw | ConvertFrom-Json
    foreach ($p in $prev.PSObject.Properties) { $runs[$p.Name] = $p.Value }
}

$expectVersion = @{ 'v116' = 'lr-tfidf-3cls-1.16'; 'v119' = 'lr-tfidf-3cls-1.19'; 'v120' = 'lr-tfidf-3cls-1.20' }
$modelDir = @{ 'v116' = '/app/artifacts/v1.16'; 'v119' = '/app/artifacts/v1.19'; 'v120' = '/app/artifacts/v1.20' }
$newCorpus = 'dataset/bypass-extended/v120-heldout-20261225'
$lockedCorpus = 'dataset/bypass'

$plan = @(
    @{ scope = 'new'; model = 'v116'; backend = 'direct' },
    @{ scope = 'new'; model = 'v116'; backend = 'ml' },
    @{ scope = 'new'; model = 'v119'; backend = 'direct' },
    @{ scope = 'new'; model = 'v119'; backend = 'ml' },
    @{ scope = 'new'; model = 'v120'; backend = 'direct' },
    @{ scope = 'new'; model = 'v120'; backend = 'ml' },
    @{ scope = 'locked'; model = 'v119'; backend = 'direct' },
    @{ scope = 'locked'; model = 'v119'; backend = 'ml' },
    @{ scope = 'locked'; model = 'v120'; backend = 'direct' },
    @{ scope = 'locked'; model = 'v120'; backend = 'ml' }
)

$currentModel = $null
foreach ($item in $plan) {
    $suffix = if ($item.backend -eq 'ml') { 'hybrid' } else { 'direct' }
    $key = "$($item.scope)_$($item.model)_$suffix"
    if ($runs.Contains($key) -and $runs[$key]) { Write-Output "SKIP $key=$($runs[$key])"; continue }

    if ($currentModel -ne $item.model) {
        $env:ML_MODEL_DIR = $modelDir[$item.model]
        docker compose up -d --force-recreate waf-ml 2>&1 | Out-Null
        $ok = $false
        for ($i = 0; $i -lt 30 -and -not $ok; $i++) {
            Start-Sleep -Seconds 4
            $h = docker exec waf-ml python -c "import urllib.request,json;print(json.load(urllib.request.urlopen('http://localhost:5001/health'))['model_version'])" 2>$null
            if ($LASTEXITCODE -eq 0 -and ($h -join '').Trim() -eq $expectVersion[$item.model]) { $ok = $true }
        }
        if (-not $ok) { throw "served model mismatch for $($item.model): got '$h'" }
        Write-Output "SERVING $($item.model) = $($expectVersion[$item.model])"
        $currentModel = $item.model
    }

    $corpus = if ($item.scope -eq 'new') { $newCorpus } else { $lockedCorpus }
    $archive = "results/v120/log-archive/$key"
    New-Item -ItemType Directory -Force -Path $archive | Out-Null
    foreach ($p in @('logs/waf/integrated/audit.log', 'logs/application/integrated/app.jsonl', 'logs/waf-ml/integrated/ml.jsonl')) {
        if (Test-Path $p) { Copy-Item $p (Join-Path $archive ([IO.Path]::GetFileName($p))) -Force }
    }

    $out = python scripts/run_experiment.py --corpus $corpus --levels 1 2 3 --crs-backend $item.backend 2>&1
    $code = $LASTEXITCODE
    $out | Set-Content "results/v120/$key.log"
    $text = ($out | Out-String)
    $m = [regex]::Match($text, '"run_id": "([^"]+)"')
    if ($code -ne 0 -or -not $m.Success) { throw "run failed $key code=$code" }
    $runs[$key] = $m.Groups[1].Value
    $runs | ConvertTo-Json | Set-Content $idsPath
    Write-Output "$key=$($runs[$key])"
}

Write-Output 'ALL_DONE'
Get-Content $idsPath
