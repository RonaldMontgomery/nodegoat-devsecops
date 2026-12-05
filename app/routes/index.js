const SessionHandler = require("./session");
const ProfileHandler = require("./profile");
const BenefitsHandler = require("./benefits");
const ContributionsHandler = require("./contributions");
const AllocationsHandler = require("./allocations");
const MemosHandler = require("./memos");
const ResearchHandler = require("./research");
const tutorialRouter = require("./tutorial");
const ErrorHandler = require("./error").errorHandler;

const index = (app, db) => {

    "use strict";

    const sessionHandler = new SessionHandler(db);
    const profileHandler = new ProfileHandler(db);
    const benefitsHandler = new BenefitsHandler(db);
    const contributionsHandler = new ContributionsHandler(db);
    const allocationsHandler = new AllocationsHandler(db);
    const memosHandler = new MemosHandler(db);
    const researchHandler = new ResearchHandler(db);

    // Middleware to check if a user is logged in
    const isLoggedIn = sessionHandler.isLoggedInMiddleware;

    //Middleware to check if user has admin rights
    const isAdmin = sessionHandler.isAdminUserMiddleware;

    // The main page of the app
    app.get("/", sessionHandler.displayWelcomePage);

    // Login form
    app.get("/login", sessionHandler.displayLoginPage);
    app.post("/login", sessionHandler.handleLoginRequest);

    // Signup form
    app.get("/signup", sessionHandler.displaySignupPage);
    app.post("/signup", sessionHandler.handleSignup);

    // Logout page
    // Fix for CSRF on logout: ending a session is a state change, so it is a POST that
    // needs the CSRF token. GET /logout no longer logs anyone out.
    app.post("/logout", sessionHandler.handleLogout);
    app.get("/logout", (req, res) => res.redirect(req.session.userId ? "/dashboard" : "/login"));

    // The main page of the app
    app.get("/dashboard", isLoggedIn, sessionHandler.displayWelcomePage);

    // Profile page
    app.get("/profile", isLoggedIn, profileHandler.displayProfile);
    app.post("/profile", isLoggedIn, profileHandler.handleProfileUpdate);

    // Contributions Page
    app.get("/contributions", isLoggedIn, contributionsHandler.displayContributions);
    app.post("/contributions", isLoggedIn, contributionsHandler.handleContributionsUpdate);

    // Benefits Page
    // Fix for A7 - Missing Function Level Access Control: only administrators may list
    // users' benefits or change them (the check existed but was commented out).
    app.get("/benefits", isLoggedIn, isAdmin, benefitsHandler.displayBenefits);
    app.post("/benefits", isLoggedIn, isAdmin, benefitsHandler.updateBenefits);

    // Allocations Page
    app.get("/allocations/:userId", isLoggedIn, allocationsHandler.displayAllocations);

    // Memos Page
    app.get("/memos", isLoggedIn, memosHandler.displayMemos);
    app.post("/memos", isLoggedIn, memosHandler.addMemos);

    // Handle redirect for learning resources link.
    // Fix for A10 - Unvalidated Redirects: the destination used to come from ?url=, so a
    // link on this host could send a logged-in user anywhere (e.g. a phishing page).
    // There is one learning resource; redirect to it and ignore the query string.
    const LEARNING_RESOURCE_URL = "https://www.khanacademy.org/economics-finance-domain/core-finance/" +
        "investment-vehicles-tutorial/ira-401ks/v/traditional-iras";
    app.get("/learn", isLoggedIn, (req, res) => res.redirect(LEARNING_RESOURCE_URL));

    // Research Page
    app.get("/research", isLoggedIn, researchHandler.displayResearch);

    // Mount tutorial router
    app.use("/tutorial", tutorialRouter);

    // Error handling middleware
    // Unknown paths get a 404 from the app itself, with the same security headers as
    // every page. Express's built-in 404 replaced helmet's CSP with "default-src 'none'",
    // which has no frame-ancestors, form-action or base-uri (ZAP 10055).
    app.use((req, res) => res.status(404).type("text/plain").send("Not Found"));

    app.use(ErrorHandler);
};

module.exports = index;
