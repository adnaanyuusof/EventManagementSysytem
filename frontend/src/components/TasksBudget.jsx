import { useState } from "react";
import api from "../api";

export default function TasksBudget({ event, onChange }) {
  const [taskTitle, setTaskTitle] = useState("");
  const [budgetCategory, setBudgetCategory] = useState("");
  const [budgetAmount, setBudgetAmount] = useState("");

  async function addTask(e) {
    e.preventDefault();
    if (!taskTitle) return;
    await api.post("/tasks/", { event: event.id, title: taskTitle, status: "TODO" });
    setTaskTitle("");
    onChange();
  }

  async function updateTaskStatus(task, status) {
    await api.patch(`/tasks/${task.id}/`, { status });
    onChange();
  }

  async function addBudgetItem(e) {
    e.preventDefault();
    if (!budgetCategory || !budgetAmount) return;
    await api.post("/budget-items/", { event: event.id, category: budgetCategory, estimated_cost: budgetAmount });
    setBudgetCategory("");
    setBudgetAmount("");
    onChange();
  }

  return (
    <div className="section">
      <h2>Tasks</h2>
      <ul className="list">
        {event.tasks.map((t) => (
          <li key={t.id}>
            {t.title} —
            <select value={t.status} onChange={(e) => updateTaskStatus(t, e.target.value)}>
              <option value="TODO">To Do</option>
              <option value="IN_PROGRESS">In Progress</option>
              <option value="DONE">Done</option>
            </select>
          </li>
        ))}
      </ul>
      <form onSubmit={addTask} className="row">
        <input placeholder="New task" value={taskTitle} onChange={(e) => setTaskTitle(e.target.value)} />
        <button type="submit">Add Task</button>
      </form>

      <h2>Budget</h2>
      <ul className="list">
        {event.budget_items.map((b) => (
          <li key={b.id}>{b.category}: estimated ${b.estimated_cost}, actual ${b.actual_cost}</li>
        ))}
      </ul>
      <form onSubmit={addBudgetItem} className="row">
        <input placeholder="Category" value={budgetCategory} onChange={(e) => setBudgetCategory(e.target.value)} />
        <input type="number" placeholder="Estimated cost" value={budgetAmount} onChange={(e) => setBudgetAmount(e.target.value)} />
        <button type="submit">Add Budget Item</button>
      </form>
    </div>
  );
}
