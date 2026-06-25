import { useState } from "react";
import { QRCodeSVG } from "qrcode.react";
import api from "../api";

export default function GuestList({ event, user, onChange }) {
  const [form, setForm] = useState({ full_name: "", email: "" });
  const [scanCode, setScanCode] = useState("");
  const isStaffOrClient = ["ADMIN", "PLANNER", "CLIENT"].includes(user.role);
  const canCheckin = ["ADMIN", "PLANNER", "VENDOR"].includes(user.role);

  async function addGuest(e) {
    e.preventDefault();
    if (!form.full_name) return;
    await api.post("/guests/", { event: event.id, ...form });
    setForm({ full_name: "", email: "" });
    onChange();
  }

  async function rsvp(guest, status) {
    await api.post(`/guests/${guest.id}/rsvp/`, { rsvp_status: status, meal_choice: guest.meal_choice || "" });
    onChange();
  }

  async function checkinByQr(e) {
    e.preventDefault();
    if (!scanCode) return;
    await api.get(`/guests/checkin-by-qr/${scanCode}/`);
    setScanCode("");
    onChange();
  }

  const myGuestRecord = user.role === "GUEST" ? event.guests.find((g) => g.user === user.id) : null;

  return (
    <div className="section">
      <h2>Guests ({event.guests.length})</h2>

      {myGuestRecord && (
        <div className="card">
          <h3>Your RSVP</h3>
          <p>Status: {myGuestRecord.rsvp_status}</p>
          <div className="row">
            <button onClick={() => rsvp(myGuestRecord, "ACCEPTED")}>Accept</button>
            <button onClick={() => rsvp(myGuestRecord, "DECLINED")}>Decline</button>
          </div>
          <p>Your check-in QR code:</p>
          <QRCodeSVG value={myGuestRecord.qr_code} size={140} />
        </div>
      )}

      {isStaffOrClient && (
        <ul className="list">
          {event.guests.map((g) => (
            <li key={g.id}>
              {g.full_name} — {g.rsvp_status} — {g.checked_in ? "Checked in" : "Not checked in"}
            </li>
          ))}
        </ul>
      )}

      {isStaffOrClient && (
        <form onSubmit={addGuest} className="row">
          <input placeholder="Guest name" value={form.full_name} onChange={(e) => setForm({ ...form, full_name: e.target.value })} />
          <input placeholder="Email" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} />
          <button type="submit">Add Guest</button>
        </form>
      )}

      {canCheckin && (
        <form onSubmit={checkinByQr} className="row">
          <input placeholder="Scan/enter QR code" value={scanCode} onChange={(e) => setScanCode(e.target.value)} />
          <button type="submit">Check In</button>
        </form>
      )}
    </div>
  );
}
