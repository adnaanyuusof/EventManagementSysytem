import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import api from "../api";
import { useAuth } from "../AuthContext";

const EVENT_TYPES = [
  { value: "WEDDING", label: "Wedding" },
  { value: "BIRTHDAY", label: "Birthday" },
  { value: "SPECIAL", label: "Special Event" },
];

function NewEventForm({ onCreated }) {
  const [form, setForm] = useState({
    name: "", event_type: "WEDDING", special_category: "", venue: "",
    date: "", budget_total: 0, client: "",
  });
  const [open, setOpen] = useState(false);

  function update(field) {
    return (e) => setForm({ ...form, [field]: e.target.value });
  }

  async function submit(e) {
    e.preventDefault();
    const payload = { ...form, client: form.client || null };
    const { data } = await api.post("/events/", payload);
    onCreated(data);
    setOpen(false);
  }

  if (!open) return <button onClick={() => setOpen(true)}>+ New Event</button>;

  return (
    <form className="card" onSubmit={submit}>
      <h3>Create Event</h3>
      <input placeholder="Event name" value={form.name} onChange={update("name")} required />
      <select value={form.event_type} onChange={update("event_type")}>
        {EVENT_TYPES.map((t) => <option key={t.value} value={t.value}>{t.label}</option>)}
      </select>
      {form.event_type === "SPECIAL" && (
        <select value={form.special_category} onChange={update("special_category")}>
          <option value="">Category</option>
          <option value="CORPORATE">Corporate</option>
          <option value="ANNIVERSARY">Anniversary</option>
          <option value="OTHER">Other</option>
        </select>
      )}
      <input placeholder="Venue" value={form.venue} onChange={update("venue")} />
      <input type="datetime-local" value={form.date} onChange={update("date")} required />
      <input type="number" placeholder="Budget total" value={form.budget_total} onChange={update("budget_total")} />
      <input type="number" placeholder="Client user ID (optional)" value={form.client} onChange={update("client")} />
      <div className="row">
        <button type="submit">Create</button>
        <button type="button" onClick={() => setOpen(false)}>Cancel</button>
      </div>
    </form>
  );
}

export default function Dashboard() {
  const { user } = useAuth();
  const [events, setEvents] = useState([]);
  const [loading, setLoading] = useState(true);

  function loadEvents() {
    api.get("/events/").then((res) => setEvents(res.data)).finally(() => setLoading(false));
  }

  useEffect(() => { loadEvents(); }, []);

  const canCreate = user?.role === "ADMIN" || user?.role === "PLANNER";

  return (
    <div>
      <h1>Welcome, {user?.username}</h1>
      <p className="subtitle">Role: {user?.role}</p>

      {canCreate && <NewEventForm onCreated={(e) => setEvents([e, ...events])} />}

      <h2>Events</h2>
      {loading ? <p>Loading...</p> : (
        <div className="event-grid">
          {events.length === 0 && <p>No events yet.</p>}
          {events.map((ev) => (
            <Link key={ev.id} to={`/events/${ev.id}`} className="event-card">
              <h3>{ev.name}</h3>
              <p>{ev.event_type} {ev.special_category && `(${ev.special_category})`}</p>
              <p>{new Date(ev.date).toLocaleString()}</p>
              <span className={`status status-${ev.status?.toLowerCase()}`}>{ev.status}</span>
              <p>Guests: {ev.guest_count}</p>
            </Link>
          ))}
        </div>
      )}
    </div>
  );
}
