<?php
/**
 * Plugin Name: PROOF X-Ray Agent Ready
 * Plugin URI: https://github.com/monsieureka/autonomous-enterprise-standard/tree/main/integrations/wordpress/proof-xray-agent-ready
 * Description: Zero-dependency WordPress & WooCommerce starter plugin serving /.well-known/jwks.json, /.well-known/llms-signature.json, /.well-known/proof-commerce.json, /llms.txt, and the optional PROOF X-Ray Verified SVG badge.
 * Version: 1.0.0
 * Requires at least: 6.0
 * Requires PHP: 7.4
 * Author: Arthur Mellin / PROOF X-Ray
 * Author URI: https://www.proofxray.com
 * License: MIT
 * Text Domain: proof-xray-agent-ready
 */

if (!defined('ABSPATH')) {
    exit;
}

define('PROOF_XRAY_AGENT_READY_OPTION', 'proof_xray_agent_ready_settings');

/**
 * Normalize a bare domain safely (lowercase, strip scheme, path, port, leading www.).
 *
 * @param string $raw Raw domain or URL.
 * @return string Empty string when invalid.
 */
function proof_xray_agent_ready_clean_domain($raw) {
    $val = strtolower(trim((string) $raw));
    $val = preg_replace('#^https?://#', '', $val);
    $parts = explode('/', $val);
    $host = preg_replace('/:\d+$/', '', $parts[0]);
    $host = preg_replace('/^www\./', '', rtrim($host, '.'));
    if (strlen($host) > 253 || preg_match('/^\d+(?:\.\d+){3}$/', $host)) {
        return '';
    }
    if (!preg_match('/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/', $host)) {
        return '';
    }
    return $host;
}

/**
 * Fail-closed JSON validator that also blocks accidental private key material.
 *
 * @param string $raw           Raw JSON text.
 * @param string $expected_kind 'jwks' | 'llms-signature' | 'commerce-quote'
 * @return array{ok:bool,json:string,error:string}
 */
function proof_xray_agent_ready_validate_json($raw, $expected_kind) {
    $trimmed = trim((string) $raw);
    if ($trimmed === '') {
        return array('ok' => true, 'json' => '', 'error' => '');
    }
    if (stripos($trimmed, 'PRIVATE KEY') !== false) {
        return array('ok' => false, 'json' => '', 'error' => 'Private key PEM material detected. Never paste private keys into WordPress.');
    }
    $decoded = json_decode($trimmed, true);
    if (!is_array($decoded) || json_last_error() !== JSON_ERROR_NONE) {
        return array('ok' => false, 'json' => '', 'error' => 'Invalid JSON syntax in ' . $expected_kind . '.');
    }
    if ($expected_kind === 'jwks') {
        if (!isset($decoded['keys']) || !is_array($decoded['keys']) || empty($decoded['keys'])) {
            return array('ok' => false, 'json' => '', 'error' => 'JWKS must contain a non-empty keys[] array.');
        }
        foreach ($decoded['keys'] as $jwk) {
            if (!is_array($jwk) || isset($jwk['d'])) {
                return array('ok' => false, 'json' => '', 'error' => 'JWKS contains private JWK parameter "d". Upload public keys only.');
            }
            if (($jwk['kty'] ?? '') !== 'OKP' || ($jwk['crv'] ?? '') !== 'Ed25519' || empty($jwk['x']) || empty($jwk['kid'])) {
                return array('ok' => false, 'json' => '', 'error' => 'Each JWKS entry must be an OKP Ed25519 public key with kid and x.');
            }
        }
    } elseif ($expected_kind === 'llms-signature') {
        if (($decoded['format'] ?? '') !== 'llms-signature/1' || ($decoded['status'] ?? '') !== 'signed') {
            return array('ok' => false, 'json' => '', 'error' => 'llms-signature.json must be a signed llms-signature/1 document.');
        }
        if (isset($decoded['payload']['expiresAt'])) {
            return array('ok' => false, 'json' => '', 'error' => 'llms-signature/1 payload must use validUntil, never expiresAt.');
        }
    } elseif ($expected_kind === 'commerce-quote') {
        if (($decoded['format'] ?? '') !== 'commerce-quote/1' || empty($decoded['digest']) || empty($decoded['signature']['value'])) {
            return array('ok' => false, 'json' => '', 'error' => 'proof-commerce.json must be a signed commerce-quote/1 envelope.');
        }
    }
    return array('ok' => true, 'json' => wp_json_encode($decoded, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), 'error' => '');
}

/**
 * Intercept /.well-known/* and /llms.txt requests early without touching theme templates.
 */
function proof_xray_agent_ready_serve_endpoints() {
    if (is_admin()) {
        return;
    }
    $uri = isset($_SERVER['REQUEST_URI']) ? wp_unslash((string) $_SERVER['REQUEST_URI']) : '';
    $path = parse_url($uri, PHP_URL_PATH);
    if (!is_string($path)) {
        return;
    }

    $routes = array(
        '/.well-known/jwks.json'           => array('field' => 'jwks_json', 'type' => 'application/json; charset=utf-8'),
        '/.well-known/llms-signature.json' => array('field' => 'llms_signature_json', 'type' => 'application/json; charset=utf-8'),
        '/.well-known/proof-commerce.json' => array('field' => 'proof_commerce_json', 'type' => 'application/json; charset=utf-8'),
        '/llms.txt'                        => array('field' => 'llms_txt', 'type' => 'text/plain; charset=utf-8'),
    );

    if (!isset($routes[$path])) {
        return;
    }

    $settings = get_option(PROOF_XRAY_AGENT_READY_OPTION, array());
    if (!is_array($settings)) {
        return;
    }
    $field = $routes[$path]['field'];
    $body = isset($settings[$field]) ? (string) $settings[$field] : '';
    if ($body === '') {
        return;
    }

    status_header(200);
    header('Content-Type: ' . $routes[$path]['type']);
    header('X-Content-Type-Options: nosniff');
    header('Cache-Control: public, max-age=300, stale-while-revalidate=3600');
    // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Verified machine-readable JSON or plain-text llms.txt served with strict Content-Type + nosniff.
    echo $body . "\n";
    exit;
}
add_action('init', 'proof_xray_agent_ready_serve_endpoints', 1);

/**
 * Render the optional PROOF X-Ray Verified badge (shortcode [proof_xray_badge]).
 *
 * @return string Safe HTML anchor + SVG image.
 */
function proof_xray_agent_ready_badge_shortcode() {
    $settings = get_option(PROOF_XRAY_AGENT_READY_OPTION, array());
    $default_host = parse_url(home_url(), PHP_URL_HOST);
    $domain = proof_xray_agent_ready_clean_domain(!empty($settings['domain']) ? $settings['domain'] : $default_host);
    if ($domain === '') {
        return '';
    }
    $href = 'https://www.proofxray.com/certifie/' . rawurlencode($domain) . '?ref=badge';
    $src  = 'https://www.proofxray.com/api/public/v1/badge/verified.svg?domain=' . rawurlencode($domain);
    return sprintf(
        '<a href="%s" rel="noopener noreferrer" target="_blank"><img src="%s" alt="%s" loading="lazy" height="20" /></a>',
        esc_url($href),
        esc_url($src),
        esc_attr('PROOF X-Ray Verified')
    );
}
add_shortcode('proof_xray_badge', 'proof_xray_agent_ready_badge_shortcode');

/**
 * Optional footer badge injection when explicitly enabled by the site administrator.
 */
function proof_xray_agent_ready_footer_badge() {
    $settings = get_option(PROOF_XRAY_AGENT_READY_OPTION, array());
    if (!empty($settings['footer_badge'])) {
        // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in proof_xray_agent_ready_badge_shortcode().
        echo '<div class="proof-xray-footer-badge" style="margin-top:0.75rem;">' . proof_xray_agent_ready_badge_shortcode() . '</div>';
    }
}
add_action('wp_footer', 'proof_xray_agent_ready_footer_badge', 20);

/**
 * Register Settings -> PROOF X-Ray Agent Ready page.
 */
function proof_xray_agent_ready_admin_menu() {
    add_options_page(
        'PROOF X-Ray Agent Ready',
        'PROOF X-Ray Agent Ready',
        'manage_options',
        'proof-xray-agent-ready',
        'proof_xray_agent_ready_render_admin'
    );
}
add_action('admin_menu', 'proof_xray_agent_ready_admin_menu');

/**
 * Admin settings screen with CSRF check and fail-closed JSON validation.
 */
function proof_xray_agent_ready_render_admin() {
    if (!current_user_can('manage_options')) {
        wp_die('Unauthorized');
    }

    $notice = '';
    $error  = '';
    $settings = get_option(PROOF_XRAY_AGENT_READY_OPTION, array());
    if (!is_array($settings)) {
        $settings = array();
    }

    if (isset($_POST['proof_xray_agent_ready_submit'])) {
        check_admin_referer('proof_xray_agent_ready_save');

        $domain_raw = isset($_POST['domain']) ? sanitize_text_field(wp_unslash($_POST['domain'])) : '';
        $domain     = $domain_raw !== '' ? proof_xray_agent_ready_clean_domain($domain_raw) : '';
        if ($domain_raw !== '' && $domain === '') {
            $error = 'Invalid domain format. Enter a bare domain such as example.com.';
        }

        $jwks_res = proof_xray_agent_ready_validate_json(
            isset($_POST['jwks_json']) ? wp_unslash($_POST['jwks_json']) : '',
            'jwks'
        );
        $sig_res = proof_xray_agent_ready_validate_json(
            isset($_POST['llms_signature_json']) ? wp_unslash($_POST['llms_signature_json']) : '',
            'llms-signature'
        );
        $com_res = proof_xray_agent_ready_validate_json(
            isset($_POST['proof_commerce_json']) ? wp_unslash($_POST['proof_commerce_json']) : '',
            'commerce-quote'
        );

        foreach (array($jwks_res, $sig_res, $com_res) as $check) {
            if (!$check['ok'] && $error === '') {
                $error = $check['error'];
            }
        }

        if ($error === '') {
            $llms_txt = isset($_POST['llms_txt']) ? trim((string) wp_unslash($_POST['llms_txt'])) : '';
            $settings = array(
                'domain'              => $domain,
                'jwks_json'           => $jwks_res['json'],
                'llms_txt'            => $llms_txt,
                'llms_signature_json' => $sig_res['json'],
                'proof_commerce_json' => $com_res['json'],
                'footer_badge'        => !empty($_POST['footer_badge']) ? 1 : 0,
            );
            update_option(PROOF_XRAY_AGENT_READY_OPTION, $settings, false);
            $notice = 'PROOF X-Ray Agent Ready endpoints saved and validated.';
        }
    }

    ?>
    <div class="wrap">
        <h1>PROOF X-Ray Agent Ready</h1>
        <p>Generate your signed offline files in 1 command with <code>npx proof-verify init --domain example.com --out ./proof-bundle</code>, then paste the public files below (never upload your <code>.proof-keys/</code> private key).</p>
        <?php if ($notice !== '') : ?>
            <div class="notice notice-success"><p><?php echo esc_html($notice); ?></p></div>
        <?php endif; ?>
        <?php if ($error !== '') : ?>
            <div class="notice notice-error"><p><?php echo esc_html($error); ?></p></div>
        <?php endif; ?>
        <form method="post">
            <?php wp_nonce_field('proof_xray_agent_ready_save'); ?>
            <table class="form-table" role="presentation">
                <tr>
                    <th scope="row"><label for="domain">Canonical Domain</label></th>
                    <td><input name="domain" id="domain" type="text" class="regular-text" placeholder="example.com" value="<?php echo esc_attr($settings['domain'] ?? ''); ?>" /></td>
                </tr>
                <tr>
                    <th scope="row"><label for="jwks_json">/.well-known/jwks.json</label></th>
                    <td><textarea name="jwks_json" id="jwks_json" rows="6" class="large-text code"><?php echo esc_textarea($settings['jwks_json'] ?? ''); ?></textarea></td>
                </tr>
                <tr>
                    <th scope="row"><label for="llms_txt">/llms.txt (exact bytes signed)</label></th>
                    <td><textarea name="llms_txt" id="llms_txt" rows="8" class="large-text code"><?php echo esc_textarea($settings['llms_txt'] ?? ''); ?></textarea></td>
                </tr>
                <tr>
                    <th scope="row"><label for="llms_signature_json">/.well-known/llms-signature.json</label></th>
                    <td><textarea name="llms_signature_json" id="llms_signature_json" rows="8" class="large-text code"><?php echo esc_textarea($settings['llms_signature_json'] ?? ''); ?></textarea></td>
                </tr>
                <tr>
                    <th scope="row"><label for="proof_commerce_json">/.well-known/proof-commerce.json</label></th>
                    <td><textarea name="proof_commerce_json" id="proof_commerce_json" rows="8" class="large-text code"><?php echo esc_textarea($settings['proof_commerce_json'] ?? ''); ?></textarea></td>
                </tr>
                <tr>
                    <th scope="row">Display Badge</th>
                    <td>
                        <label>
                            <input name="footer_badge" type="checkbox" value="1" <?php checked(!empty($settings['footer_badge'])); ?> />
                            Display the <strong>PROOF X-Ray Verified</strong> badge in the site footer (or use shortcode <code>[proof_xray_badge]</code>)
                        </label>
                    </td>
                </tr>
            </table>
            <p class="submit">
                <button type="submit" name="proof_xray_agent_ready_submit" class="button button-primary">Save &amp; Validate</button>
            </p>
        </form>
    </div>
    <?php
}
