const express = require("express");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const nodemailer = require("nodemailer");
const { v4: uuidv4 } = require("uuid");
require("dotenv").config();

const app = express();
app.use(express.json());

// In-memory storage
let users = [];
let events = [];

/* ==============================
   EMAIL CONFIGURATION
================================= */
const transporter = nodemailer.createTransport({
  service: "gmail",
  auth: {
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS,
  },
});

/* ==============================
   AUTH MIDDLEWARE
================================= */
const authenticateToken = (req, res, next) => {
  const token = req.headers["authorization"];
  if (!token) return res.status(401).json({ message: "Access denied" });

  jwt.verify(token.split(" ")[1], process.env.JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ message: "Invalid token" });
    req.user = user;
    next();
  });
};

/* ==============================
   REGISTER USER
   POST /register
================================= */
app.post("/register", async (req, res) => {
  try {
    const { name, email, password, role } = req.body;

    const hashedPassword = await bcrypt.hash(password, 10);

    const newUser = {
      id: uuidv4(),
      name,
      email,
      password: hashedPassword,
      role: role || "attendee",
      registeredEvents: [],
    };

    users.push(newUser);

    res.status(201).json({ message: "User registered successfully" });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

/* ==============================
   LOGIN USER
   POST /login
================================= */
app.post("/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    const user = users.find((u) => u.email === email);
    if (!user) return res.status(400).json({ message: "User not found" });

    const validPassword = await bcrypt.compare(password, user.password);
    if (!validPassword)
      return res.status(400).json({ message: "Invalid password" });

    const token = jwt.sign(
      { id: user.id, role: user.role },
      process.env.JWT_SECRET,
      { expiresIn: "1h" }
    );

    res.json({ token });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

/* ==============================
   CREATE EVENT (Organizer Only)
   POST /events
================================= */
app.post("/events", authenticateToken, (req, res) => {
  if (req.user.role !== "organizer")
    return res.status(403).json({ message: "Only organizers can create events" });

  const { title, date, time, description } = req.body;

  const newEvent = {
    id: uuidv4(),
    title,
    date,
    time,
    description,
    organizerId: req.user.id,
    participants: [],
  };

  events.push(newEvent);
  res.status(201).json(newEvent);
});

/* ==============================
   GET ALL EVENTS
================================= */
app.get("/events", authenticateToken, (req, res) => {
  res.json(events);
});

/* ==============================
   UPDATE EVENT
================================= */
app.put("/events/:id", authenticateToken, (req, res) => {
  const event = events.find((e) => e.id === req.params.id);

  if (!event) return res.status(404).json({ message: "Event not found" });

  if (event.organizerId !== req.user.id)
    return res.status(403).json({ message: "Not authorized" });

  Object.assign(event, req.body);
  res.json(event);
});

/* ==============================
   DELETE EVENT
================================= */
app.delete("/events/:id", authenticateToken, (req, res) => {
  const eventIndex = events.findIndex((e) => e.id === req.params.id);

  if (eventIndex === -1)
    return res.status(404).json({ message: "Event not found" });

  if (events[eventIndex].organizerId !== req.user.id)
    return res.status(403).json({ message: "Not authorized" });

  events.splice(eventIndex, 1);
  res.json({ message: "Event deleted" });
});

/* ==============================
   REGISTER FOR EVENT
   POST /events/:id/register
================================= */
app.post("/events/:id/register", authenticateToken, async (req, res) => {
  try {
    const event = events.find((e) => e.id === req.params.id);
    const user = users.find((u) => u.id === req.user.id);

    if (!event) return res.status(404).json({ message: "Event not found" });

    if (event.participants.includes(user.id))
      return res.status(400).json({ message: "Already registered" });

    event.participants.push(user.id);
    user.registeredEvents.push(event.id);

    // Send Email
    await transporter.sendMail({
      from: process.env.EMAIL_USER,
      to: user.email,
      subject: "Event Registration Successful",
      text: `You have successfully registered for ${event.title}`,
    });

    res.json({ message: "Registered successfully & email sent" });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

/* ==============================
   START SERVER
================================= */
app.listen(3000, () => {
  console.log("Server running on port 3000");
});