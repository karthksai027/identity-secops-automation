#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
<#
    Checks the offline token and SAML decoders with tokens and responses built inside the
    test, so nothing real is needed and nothing leaves the machine.
    Run locally:  Invoke-Pester -Path ./tests/IdentityProtocols.Tests.ps1 -Output Detailed
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '', Justification = 'Pester shares variables across BeforeAll/It blocks')]
param()

BeforeAll {
    $repoRoot = Split-Path -Path $PSScriptRoot -Parent
}

Describe 'ConvertFrom-JwtToken' {

    BeforeAll {
        $script = Join-Path $repoRoot 'Identity-Protocols/ConvertFrom-JwtToken.ps1'

        function ConvertTo-Base64Url { param([byte[]]$Bytes) [Convert]::ToBase64String($Bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_') }
        function ConvertTo-B64Json { param($Object) ConvertTo-Base64Url ([Text.Encoding]::UTF8.GetBytes(($Object | ConvertTo-Json -Compress -Depth 5))) }

        # A throwaway RSA key and a matching JWKS file stand in for Entra ID
        $rsa = [System.Security.Cryptography.RSA]::Create(2048)
        $pub = $rsa.ExportParameters($false)
        $jwksPath = Join-Path $TestDrive 'jwks.json'
        @{ keys = @(@{ kty = 'RSA'; kid = 'test-key'; n = (ConvertTo-Base64Url $pub.Modulus); e = (ConvertTo-Base64Url $pub.Exponent) }) } |
            ConvertTo-Json -Depth 5 | Set-Content -Path $jwksPath

        function Get-TestJwt {
            param([hashtable]$Claims, [string]$Alg = 'RS256')
            $h = ConvertTo-B64Json @{ alg = $Alg; typ = 'JWT'; kid = 'test-key' }
            $p = ConvertTo-B64Json $Claims
            if ($Alg -eq 'none') { return "$h.$p." }
            $sig = $rsa.SignData([Text.Encoding]::ASCII.GetBytes("$h.$p"), [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
            "$h.$p.$(ConvertTo-Base64Url $sig)"
        }

        $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        $userClaims = @{
            iss = 'https://login.microsoftonline.com/00000000-0000-0000-0000-000000000001/v2.0'
            aud = 'api://hr-portal'; upn = 'jdoe@contoso.com'; scp = 'User.Read Files.Read'
            amr = @('pwd', 'mfa'); iat = $now - 60; nbf = $now - 60; exp = $now + 3600
        }
    }

    It 'reads a delegated user token' {
        $r = & $script -Token (Get-TestJwt $userClaims)
        $r.TokenType | Should -Be 'Access token (delegated, on behalf of a user)'
        $r.User | Should -Be 'jdoe@contoso.com'
        $r.Scopes | Should -Be 'User.Read Files.Read'
        $r.Warnings | Should -BeNullOrEmpty
    }

    It 'accepts a token pasted with the "Bearer " prefix' {
        $r = & $script -Token ('Bearer ' + (Get-TestJwt $userClaims))
        $r.User | Should -Be 'jdoe@contoso.com'
    }

    It 'warns when the token has expired' {
        $c = $userClaims.Clone(); $c.exp = $now - 600
        (& $script -Token (Get-TestJwt $c)).Warnings | Should -Match 'Expired'
    }

    It 'warns when the user signed in without MFA' {
        $c = $userClaims.Clone(); $c.amr = @('pwd')
        (& $script -Token (Get-TestJwt $c)).Warnings | Should -Match 'No MFA'
    }

    It 'warns about an unsigned token (alg none)' {
        (& $script -Token (Get-TestJwt $userClaims -Alg 'none')).Warnings | Should -Match 'unsigned'
    }

    It 'flags an app-only token with no roles' {
        $c = @{ iss = $userClaims.iss; aud = 'api://hr-portal'; appid = '11111111-2222-3333-4444-555555555555'; idtyp = 'app'; exp = $now + 3600 }
        $r = & $script -Token (Get-TestJwt $c)
        $r.TokenType | Should -Be 'Access token (app-only, client credentials)'
        $r.Warnings | Should -Match 'no roles'
    }

    It 'verifies a good signature against the key file' {
        (& $script -Token (Get-TestJwt $userClaims) -VerifySignature -JwksPath $jwksPath).Signature | Should -Match '^Valid'
    }

    It 'catches a token whose payload was changed after signing' {
        $parts = (Get-TestJwt $userClaims).Split('.')
        $c = $userClaims.Clone(); $c.upn = 'admin@contoso.com'
        $tampered = '{0}.{1}.{2}' -f $parts[0], (ConvertTo-B64Json $c), $parts[2]
        $r = & $script -Token $tampered -VerifySignature -JwksPath $jwksPath
        $r.Signature | Should -Match '^INVALID'
        $r.Warnings | Should -Match 'Signature is invalid'
    }

    It 'refuses something that is not a JWT' {
        { & $script -Token 'not.a-jwt' } | Should -Throw '*expected 3 dot-separated parts*'
    }

    It 'explains that an encrypted token (JWE) cannot be read' {
        { & $script -Token 'a.b.c.d.e' } | Should -Throw '*encrypted token*'
    }
}

Describe 'ConvertFrom-SamlResponse' {

    BeforeAll {
        $script = Join-Path $repoRoot 'Identity-Protocols/ConvertFrom-SamlResponse.ps1'

        function Get-TestSamlResponse {
            param(
                [string]$Audience = 'https://zoho.example.com/saml',
                [string]$Recipient = 'https://zoho.example.com/acs',
                [datetime]$NotOnOrAfter = [DateTime]::UtcNow.AddMinutes(5),
                [string]$StatusCode = 'urn:oasis:names:tc:SAML:2.0:status:Success'
            )
            $t = { param($d) $d.ToString('yyyy-MM-ddTHH:mm:ssZ') }
            $now = [DateTime]::UtcNow
            @"
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r1" Version="2.0" IssueInstant="$(& $t $now)" Destination="$Recipient">
  <saml:Issuer>https://sts.windows.net/00000000-0000-0000-0000-000000000001/</saml:Issuer>
  <samlp:Status><samlp:StatusCode Value="$StatusCode"/></samlp:Status>
  <saml:Assertion ID="_a1" Version="2.0" IssueInstant="$(& $t $now)">
    <saml:Issuer>https://sts.windows.net/00000000-0000-0000-0000-000000000001/</saml:Issuer>
    <saml:Subject>
      <saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">jdoe@contoso.com</saml:NameID>
      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
        <saml:SubjectConfirmationData NotOnOrAfter="$(& $t $NotOnOrAfter)" Recipient="$Recipient"/>
      </saml:SubjectConfirmation>
    </saml:Subject>
    <saml:Conditions NotBefore="$(& $t $now.AddMinutes(-5))" NotOnOrAfter="$(& $t $NotOnOrAfter)">
      <saml:AudienceRestriction><saml:Audience>$Audience</saml:Audience></saml:AudienceRestriction>
    </saml:Conditions>
    <saml:AttributeStatement>
      <saml:Attribute Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"><saml:AttributeValue>jdoe@contoso.com</saml:AttributeValue></saml:Attribute>
      <saml:Attribute Name="http://schemas.microsoft.com/ws/2008/06/identity/claims/groups"><saml:AttributeValue>g1</saml:AttributeValue><saml:AttributeValue>g2</saml:AttributeValue></saml:Attribute>
    </saml:AttributeStatement>
  </saml:Assertion>
</samlp:Response>
"@
        }

        # What a browser capture looks like: the response base64-encoded
        function ConvertTo-Base64Text { param([string]$Xml) [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Xml)) }
    }

    It 'decodes a base64 response and reads the subject and claims' {
        $r = & $script -SamlMessage (ConvertTo-Base64Text (Get-TestSamlResponse))
        $r.Status | Should -Be 'Success'
        $r.NameId | Should -Be 'jdoe@contoso.com'
        $r.Audience | Should -Be 'https://zoho.example.com/saml'
        $r.Claims.'http://schemas.microsoft.com/ws/2008/06/identity/claims/groups' | Should -Be 'g1; g2'
    }

    It 'reads raw XML too' {
        (& $script -SamlMessage (Get-TestSamlResponse)).NameId | Should -Be 'jdoe@contoso.com'
    }

    It 'warns that an unsigned response must be rejected' {
        (& $script -SamlMessage (Get-TestSamlResponse)).Warnings | Should -Match 'Nothing is signed'
    }

    It 'flags an Identifier (audience) mismatch' {
        $r = & $script -SamlMessage (Get-TestSamlResponse) -ExpectedAudience 'https://zoho.example.com/other'
        $r.Warnings | Should -Match 'does not match expected'
    }

    It 'flags a Reply URL mismatch' {
        $r = & $script -SamlMessage (Get-TestSamlResponse) -ExpectedReplyUrl 'https://zoho.example.com/wrong'
        $r.Warnings | Should -Match 'Reply URL'
    }

    It 'flags an expired assertion' {
        $r = & $script -SamlMessage (Get-TestSamlResponse -NotOnOrAfter ([DateTime]::UtcNow.AddHours(-2)))
        $r.Warnings | Should -Match 'expired'
    }

    It 'reports a failed sign-in status' {
        $r = & $script -SamlMessage (Get-TestSamlResponse -StatusCode 'urn:oasis:names:tc:SAML:2.0:status:Requester')
        $r.Status | Should -Be 'Requester'
        $r.Warnings | Should -Match 'not Success'
    }
}
