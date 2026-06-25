import { useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import api from "../api";
import { useAuth } from "../AuthContext";
import GuestList from "../components/GuestList";
import VendorAssignments from "../components/VendorAssignments";
import TasksBudget from "../components/TasksBudget";

export default function EventDetail() {
  const { id } = useParams();
  const { user } = useAuth();
  const [event, setEvent] = useState(null);

  function reload() {
    api.get(`/events/${id}/`).then((res) => setEvent(res.data));
  }

  useEffect(() => { reload(); }, [id]);

  if (!event) return <p>Loading...</p>;

  const isStaff = user.role === "ADMIN" || user.role === "PLANNER";

  return (
    <div>
      <h1>{event.name}</h1>
      <p>{event.event_type} {event.special_category && `(${event.special_category})`} — {event.status}</p>
      <p>Venue: {event.venue || "TBD"} | Date: {new Date(event.date).toLocaleString()}</p>
      <p>Budget total: ${event.budget_total}</p>

      {(isStaff) && <TasksBudget event={event} onChange={reload} />}

      <VendorAssignments event={event} user={user} onChange={reload} />

      <GuestList event={event} user={user} onChange={reload} />
    </div>
  );
}
