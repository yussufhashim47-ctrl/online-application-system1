<?php
require_once __DIR__ . '/config/config.php';

if (is_logged_in()) {
    redirect(is_admin() ? 'admin/index.php' : 'dashboard.php');
}

$errors = [];
$fullName = $email = $phone = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!verify_csrf()) {
        $errors['csrf'] = t('err_csrf');
    }

    $fullName = post('full_name');
    $email    = strtolower(post('email'));
    $phone    = post('phone');
    $pass     = (string) ($_POST['password'] ?? '');
    $pass2    = (string) ($_POST['confirm_password'] ?? '');

    if ($fullName === '') {
        $errors['full_name'] = t('err_required');
    }
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $errors['email'] = t('err_email_invalid');
    } elseif (db_value('SELECT COUNT(*) FROM users WHERE email = ?', [$email])) {
        $errors['email'] = t('err_email_taken');
    }
    if (!preg_match('/^[0-9+\-\s()]{9,15}$/', $phone)) {
        $errors['phone'] = t('err_phone_invalid');
    }
    if (strlen($pass) < 8) {
        $errors['password'] = t('err_password_short');
    } elseif ($pass !== $pass2) {
        $errors['confirm_password'] = t('err_password_mismatch');
    }

    if (!$errors) {
        $userId = db_insert(
            "INSERT INTO users (full_name, email, phone, password_hash, role) VALUES (?,?,?,?,'applicant')",
            [$fullName, $email, $phone, password_hash($pass, PASSWORD_DEFAULT)]
        );
        $appNo = generate_application_no();
        db_insert('INSERT INTO applications (user_id, application_no) VALUES (?,?)', [$userId, $appNo]);

        session_regenerate_id(true);
        $_SESSION['user_id'] = $userId;
        $_SESSION['role']    = 'applicant';
        log_activity($userId, 'register', $appNo);
        set_flash('success', t('msg_register_success'));
        redirect('apply.php');
    }
}

$pageTitle = t('register_heading');
include __DIR__ . '/includes/header.php';
?>
<div class="auth-wrap">
    <div class="auth-card">
        <h1><?= e(t('register_heading')) ?></h1>
        <p class="sub"><?= e(t('register_subtitle')) ?></p>

        <form method="post" class="js-validate" novalidate
              data-msg-required="<?= e(t('err_required')) ?>"
              data-msg-email="<?= e(t('err_email_invalid')) ?>"
              data-msg-phone="<?= e(t('err_phone_invalid')) ?>"
              data-msg-password="<?= e(t('err_password_short')) ?>"
              data-msg-match="<?= e(t('err_password_mismatch')) ?>"
              data-msg-range="<?= e(t('err_range')) ?>"
              data-msg-file-type="<?= e(t('err_file_type')) ?>"
              data-msg-file-size="<?= e(t('err_file_size')) ?>">
            <?= csrf_field() ?>

            <div class="form-group">
                <label for="full_name"><?= e(t('lbl_full_name')) ?> <span class="required-star">*</span></label>
                <input type="text" id="full_name" name="full_name" class="form-control<?= invalid_class($errors, 'full_name') ?>"
                       value="<?= e($fullName) ?>" placeholder="<?= e(t('ph_full_name')) ?>" required autofocus>
                <?= field_error($errors, 'full_name') ?>
            </div>

            <div class="form-group">
                <label for="email"><?= e(t('lbl_email')) ?> <span class="required-star">*</span></label>
                <input type="email" id="email" name="email" class="form-control<?= invalid_class($errors, 'email') ?>"
                       value="<?= e($email) ?>" placeholder="<?= e(t('ph_email')) ?>" required>
                <?= field_error($errors, 'email') ?>
            </div>

            <div class="form-group">
                <label for="phone"><?= e(t('lbl_phone')) ?> <span class="required-star">*</span></label>
                <input type="text" id="phone" name="phone" data-rule="phone" class="form-control<?= invalid_class($errors, 'phone') ?>"
                       value="<?= e($phone) ?>" placeholder="<?= e(t('ph_phone')) ?>" required>
                <?= field_error($errors, 'phone') ?>
            </div>

            <div class="grid grid-2">
                <div class="form-group">
                    <label for="password"><?= e(t('lbl_password')) ?> <span class="required-star">*</span></label>
                    <input type="password" id="password" name="password" data-rule="password"
                           class="form-control<?= invalid_class($errors, 'password') ?>" placeholder="<?= e(t('ph_password')) ?>" required>
                    <?= field_error($errors, 'password') ?>
                </div>
                <div class="form-group">
                    <label for="confirm_password"><?= e(t('lbl_confirm_password')) ?> <span class="required-star">*</span></label>
                    <input type="password" id="confirm_password" name="confirm_password" data-match="password"
                           class="form-control<?= invalid_class($errors, 'confirm_password') ?>" placeholder="<?= e(t('ph_confirm_password')) ?>" required>
                    <?= field_error($errors, 'confirm_password') ?>
                </div>
            </div>

            <button type="submit" class="btn btn-primary btn-block btn-lg"><?= e(t('btn_register')) ?></button>
        </form>

        <div class="auth-footer">
            <?= e(t('link_have_account')) ?> <a href="<?= e(url('login.php')) ?>"><?= e(t('btn_login')) ?></a>
        </div>
    </div>
</div>
<?php include __DIR__ . '/includes/footer.php'; ?>
