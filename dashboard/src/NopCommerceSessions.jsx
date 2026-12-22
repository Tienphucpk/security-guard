import React, { useEffect, useState } from 'react';

export default function NopCommerceSessions() {
  const [recent, setRecent] = useState([]);
  const [selection, setSelection] = useState('');
  const [timeline, setTimeline] = useState([]);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let controller;
    const refresh = async () => {
      controller?.abort();
      controller = new AbortController();
      const signal = controller.signal;
      try {
        const load = async sessionId => {
          const params = new URLSearchParams({ flow: 'nopcommerce', limit: '50' });
          if (sessionId) params.set('sessionId', sessionId);
          const response = await fetch(`/api/monitoring/evidence?${params}`, { signal });
          if (!response.ok) throw new Error('Không tải được dữ liệu phiên.');
          return (await response.json()).evidence;
        };
        const [latest, selected] = await Promise.all([load(), selection ? load(selection) : []]);
        if (signal.aborted) return;
        setRecent(latest);
        setTimeline(selected);
        setError('');
      } catch {
        if (!signal.aborted) setError('Không tải được dữ liệu phiên. Hệ thống sẽ thử lại.');
      } finally {
        if (!signal.aborted) setLoading(false);
      }
    };
    refresh();
    const timer = setInterval(refresh, 4000);
    return () => { clearInterval(timer); controller?.abort(); };
  }, [selection]);

  const sessions = new Map();
  for (const event of recent) {
    if (!sessions.has(event.sessionId)) sessions.set(event.sessionId, false);
    if (event.evidence?.sessionBehavior?.alerted) sessions.set(event.sessionId, true);
  }
  if (selection && !sessions.has(selection)) sessions.set(selection, false);
  const alert = timeline.find(event => event.evidence?.sessionBehavior?.alerted);
  const chronological = [...timeline].reverse();

  return (
    <div className="card" style={{ padding: '1rem', marginBottom: '1.25rem' }}>
      <h3 style={{ marginTop: 0 }}>Phiên tìm kiếm và xem sản phẩm trên nopCommerce</h3>
      <label htmlFor="nopcommerce-session">Phiên gần đây</label>
      <select id="nopcommerce-session" className="form-input" value={selection} onChange={event => {
        setTimeline([]);
        setLoading(true);
        setSelection(event.target.value);
      }}>
        <option value="">Chọn phiên</option>
        {[...sessions].map(([id, alerted]) => (
          <option key={id} value={id}>{id.slice(0, 12)}{alerted ? ' · Có cảnh báo phiên' : ''}</option>
        ))}
      </select>
      {error && <p role="status">{error}</p>}
      {loading && <p role="status">Đang tải phiên…</p>}
      {!loading && !error && !sessions.size && <p>Chưa có lượt tìm kiếm hoặc xem sản phẩm qua Gateway.</p>}
      {!!timeline.length && (
        <>
          <p role="status">{alert
            ? `Cảnh báo phiên · ${alert.evidence.sessionBehavior.reason} Gateway tiếp tục phục vụ request.`
            : 'Chưa có cảnh báo theo phiên trong các sự kiện đang hiển thị.'}</p>
          <div style={{ overflowX: 'auto' }}>
            <table className="table">
              <thead>
                <tr><th>Thời gian</th><th>Thao tác</th><th>Quyết định</th><th>Bằng chứng</th></tr>
              </thead>
              <tbody>
                {chronological.map(event => (
                  <tr key={event.id}>
                    <td><time dateTime={event.timestamp}>{new Date(event.timestamp).toLocaleTimeString('vi-VN')}</time></td>
                    <td>{event.operationType === 'search' ? 'Tìm kiếm' : 'Xem sản phẩm'}</td>
                    <td>{event.decision}</td>
                    <td>
                      {event.evidence?.sessionBehavior?.reason || 'Đã ghi nhận thao tác tìm kiếm.'}
                      <br /><code title={event.requestId}>{event.requestId}</code>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {timeline.length === 50 && <p>Hiển thị 50 thao tác gần nhất của phiên.</p>}
        </>
      )}
    </div>
  );
}
