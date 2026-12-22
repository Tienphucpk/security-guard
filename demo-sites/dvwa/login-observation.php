<?php
header('Cache-Control: no-store');
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    http_response_code(401);
    header('Content-Type: text/plain; charset=utf-8');
    exit('Mẫu quan sát đăng nhập thất bại');
}
?>
<!doctype html>
<html lang="vi"><meta charset="utf-8"><title>DVWA · Quan sát đăng nhập</title>
<main>
<h1>DVWA · Quan sát đăng nhập thất bại</h1>
<p>Mỗi lần bấm tạo một phản hồi HTTP 401 mô phỏng. Trang này không nhận tài khoản hay mật khẩu.</p>
<button type="button" id="send">Gửi một lần thất bại</button>
<ol id="results" aria-live="polite"></ol>
</main>
<script>
const button = document.getElementById('send');
button.onclick = async () => {
  button.disabled = true;
  const row = document.createElement('li');
  try {
    const response = await fetch(location.pathname, {method: 'POST', credentials: 'omit'});
    row.textContent = 'HTTP ' + response.status + ' · ' + (response.headers.get('X-Request-Id') || 'Thiếu mã Gateway');
  } catch {
    row.textContent = 'Không nhận được phản hồi.';
  } finally {
    document.getElementById('results').append(row);
    button.disabled = false;
  }
};
</script>
</html>
