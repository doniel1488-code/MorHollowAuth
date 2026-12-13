package ru.morhollow.auth;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.minimessage.MiniMessage;
import org.bukkit.Bukkit;
import org.bukkit.command.Command;
import org.bukkit.command.CommandSender;
import org.bukkit.configuration.file.YamlConfiguration;
import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import io.papermc.paper.event.player.AsyncChatEvent;
import org.bukkit.event.player.PlayerCommandPreprocessEvent;
import org.bukkit.event.player.PlayerJoinEvent;
import org.bukkit.event.player.PlayerMoveEvent;
import org.bukkit.event.player.PlayerQuitEvent;
import org.bukkit.event.player.PlayerInteractEvent;
import org.bukkit.event.block.BlockBreakEvent;
import org.bukkit.event.block.BlockPlaceEvent;
import org.bukkit.plugin.java.JavaPlugin;

public final class MorHollowAuth extends JavaPlugin implements Listener {
    private static final MiniMessage MINI = MiniMessage.miniMessage();
    private static final int ITERATIONS = 210000;
    private static final SecureRandom RANDOM = new SecureRandom();
    private final Set<UUID> authenticated = ConcurrentHashMap.newKeySet();
    private final ConcurrentHashMap<UUID, Long> deadlines = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<UUID, Integer> failures = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<UUID, Long> lockedUntil = new ConcurrentHashMap<>();
    private final Map<UUID, String> pending = new ConcurrentHashMap<>();
    private final Map<UUID, String> registrationPassword = new ConcurrentHashMap<>();
    private YamlConfiguration accounts;
    private Path accountsFile;
    private AuthAccountStore accountStore;
    private byte[] sessionHmacKey;
    public boolean isAuthenticated(UUID id) { return authenticated.contains(id); }

    @Override public void onEnable() {
        saveDefaultConfig(); accountsFile=getDataFolder().toPath().resolve("accounts.yml");
        accounts=YamlConfiguration.loadConfiguration(accountsFile.toFile());accountStore=new AuthAccountStore(accounts);
        try { loadSessionHmacKey(); } catch (IOException ex) { getLogger().severe("Cannot load IP-session signing key: "+ex.getMessage()); Bukkit.getPluginManager().disablePlugin(this); return; }
        Bukkit.getPluginManager().registerEvents(this,this);
        Bukkit.getScheduler().runTaskTimer(this,this::checkTimeouts,20L,20L);
        getLogger().info("MorHollowAuth enabled with PBKDF2-HMAC-SHA256 password hashes.");
    }
    @Override public void onDisable() { authenticated.clear(); deadlines.clear(); }
    public boolean onCommand(CommandSender sender,Command command,String label,String[] args) {
        if (!(sender instanceof Player p)) { sender.sendMessage("Команда доступна игроку в игре."); return true; }
        String name=command.getName().toLowerCase(Locale.ROOT), key="accounts."+p.getName().toLowerCase(Locale.ROOT);
        try {
            if (name.equals("register")) {
                if(args.length!=0){p.sendMessage("Для безопасности введи /register без пароля, затем ответь в чате.");return true;}
                if(accounts.contains(key+".hash")){p.sendMessage("Аккаунт уже создан. Используй /login.");return true;}
                pending.put(p.getUniqueId(),"register-first");p.sendMessage("Введи новый пароль в чат. Сообщение не будет опубликовано.");return true;
            }
            if (name.equals("login")) {
                if(args.length!=0){p.sendMessage("Для безопасности введи /login без пароля, затем ответь в чате.");return true;}
                if(!accounts.contains(key+".hash")){p.sendMessage("Сначала создай аккаунт командой /register.");return true;}
                UUID id=p.getUniqueId();if(lockedUntil.getOrDefault(id,0L)>System.currentTimeMillis()){p.kick(Component.text("Слишком много попыток входа."));return true;}
                pending.put(id,"login");p.sendMessage("Введи пароль в чат. Сообщение не будет опубликовано.");
                return true;
            }
            if(name.equals("cancel")){ boolean cancelled=pending.remove(p.getUniqueId())!=null; registrationPassword.remove(p.getUniqueId()); sendText(p,cancelled ? "Ввод отменён." : "Сейчас нет активного ввода."); return true; }
            if(name.equals("changepassword")){
                if(!isAuthenticated(p.getUniqueId())){p.sendMessage("Сначала войди в аккаунт.");return true;}
                if(args.length!=0){p.sendMessage("Для безопасности введи /changepassword без пароля.");return true;}
                pending.put(p.getUniqueId(),"change-current");p.sendMessage("Введи текущий пароль в чат. Сообщение не будет опубликовано.");return true;
            }
        } catch(Exception e){getLogger().severe("Account operation failed: "+e.getClass().getSimpleName());p.sendMessage("Не удалось выполнить операцию. Обратись к администрации.");return true;}
        return false;
    }
    @EventHandler public void join(PlayerJoinEvent e) {
        Player p=e.getPlayer();
        UUID id=p.getUniqueId();
        authenticated.remove(id);
        String key="accounts."+p.getName().toLowerCase(Locale.ROOT);
        sendHeader(p,"АВТОРИЗАЦИЯ");
        if(accounts.contains(key+".hash") && restoreIpSession(p,key)) {
            sendText(p,"Доверенная IP-сессия восстановлена. Авторизация выполнена.");
            return;
        }
        deadlines.put(id,System.currentTimeMillis()+getConfig().getInt("login-timeout-seconds",45)*1000L);
        if(accounts.contains(key+".hash")) {
            sendText(p,"Аккаунт найден. Для входа введи <#B49AFF>/login</#B49AFF>.");
        } else {
            sendText(p,"Аккаунт не найден. Для регистрации введи <#B49AFF>/register</#B49AFF>.");
        }
        sendText(p,"Пароль вводится следующим сообщением и не публикуется.");
        sendText(p,"Для отмены ввода: <#B49AFF>/cancel</#B49AFF>.");
    }
    @EventHandler public void quit(PlayerQuitEvent e){UUID id=e.getPlayer().getUniqueId();authenticated.remove(id);deadlines.remove(id);failures.remove(id);pending.remove(id);registrationPassword.remove(id);}
    @EventHandler(priority=EventPriority.HIGHEST,ignoreCancelled=true) public void move(PlayerMoveEvent e){if(!isAuthenticated(e.getPlayer().getUniqueId())&&e.getTo()!=null&&(e.getFrom().getX()!=e.getTo().getX()||e.getFrom().getZ()!=e.getTo().getZ()))e.setTo(e.getFrom());}
    @EventHandler(priority=EventPriority.HIGHEST,ignoreCancelled=true) public void chat(AsyncChatEvent e){
        UUID id=e.getPlayer().getUniqueId();String step=pending.get(id);
        if(step==null){if(!isAuthenticated(id))e.setCancelled(true);return;}
        e.setCancelled(true);String secret=net.kyori.adventure.text.serializer.plain.PlainTextComponentSerializer.plainText().serialize(e.message());
        Player player=e.getPlayer();Bukkit.getScheduler().runTask(this,()->handleSecret(player,step,secret));
    }
    private void handleSecret(Player p,String step,String secret){
        UUID id=p.getUniqueId();String key="accounts."+p.getName().toLowerCase(Locale.ROOT);
        try{
            if(step.equals("register-first")){
                int min=getConfig().getInt("minimum-password-length",10);if(secret.length()<min||secret.length()>128){pending.remove(id);p.sendMessage("Пароль должен содержать от "+min+" до 128 символов. Повтори /register.");return;}
                registrationPassword.put(id,secret);pending.put(id,"register-repeat");p.sendMessage("Повтори пароль в чате.");return;
            }
            if(step.equals("register-repeat")){
                String first=registrationPassword.remove(id);pending.remove(id);if(first==null||!first.equals(secret)){p.sendMessage("Пароли не совпали. Повтори /register.");return;}
                accountStore.register(p.getName(),secret);saveAccounts();saveIpSession(p,key);authenticated.add(id);deadlines.remove(id);p.sendMessage("Аккаунт создан, вход выполнен.");return;
            }
            if(step.equals("login")){
                pending.remove(id);AuthAccountStore.Account account=accountStore.authenticate(p.getName(),secret);saveAccounts();
                boolean valid=account!=null;
                if(valid){saveIpSession(p,key);authenticated.add(id);deadlines.remove(id);failures.remove(id);p.sendMessage("Авторизация прошла успешно.");}else{int n=failures.merge(id,1,Integer::sum);p.sendMessage("Неверный пароль. Попыток: "+n+"/5");if(n>=5){lockedUntil.put(id,System.currentTimeMillis()+300000);p.kick(Component.text("Слишком много неверных паролей."));}}return;
            }
            if(step.equals("change-current")){
                byte[] salt=Base64.getDecoder().decode(accounts.getString(key+".salt"));byte[] expected=Base64.getDecoder().decode(accounts.getString(key+".hash"));
                if(!MessageDigest.isEqual(expected,derive(secret.toCharArray(),salt,accounts.getInt(key+".iterations",ITERATIONS)))){pending.remove(id);p.sendMessage("Текущий пароль неверен.");return;}
                pending.put(id,"change-new");p.sendMessage("Введи новый пароль в чат.");return;
            }
            if(step.equals("change-new")){pending.remove(id);int min=getConfig().getInt("minimum-password-length",10);if(secret.length()<min||secret.length()>128){p.sendMessage("Недопустимая длина нового пароля.");return;}byte[] salt=new byte[16];RANDOM.nextBytes(salt);accounts.set(key+".salt",Base64.getEncoder().encodeToString(salt));accounts.set(key+".hash",Base64.getEncoder().encodeToString(derive(secret.toCharArray(),salt,ITERATIONS)));saveAccounts();saveIpSession(p,key);p.sendMessage("Пароль изменён.");}
        }catch(Exception ex){pending.remove(id);registrationPassword.remove(id);getLogger().severe("Account operation failed: "+ex.getClass().getSimpleName());p.sendMessage("Не удалось выполнить операцию. Обратись к администрации.");}
    }
    @EventHandler(priority=EventPriority.HIGHEST,ignoreCancelled=true) public void command(PlayerCommandPreprocessEvent e){if(isAuthenticated(e.getPlayer().getUniqueId()))return;String c=e.getMessage().split(" ",2)[0].toLowerCase(Locale.ROOT);if(!Set.of("/login","/register","/changepassword","/cancel").contains(c)){e.setCancelled(true);e.getPlayer().sendMessage("Сначала авторизуйся: /login или /register.");}}
    @EventHandler(priority=EventPriority.HIGHEST,ignoreCancelled=true) public void interact(PlayerInteractEvent e){if(!isAuthenticated(e.getPlayer().getUniqueId()))e.setCancelled(true);}
    @EventHandler(priority=EventPriority.HIGHEST,ignoreCancelled=true) public void breakBlock(BlockBreakEvent e){if(!isAuthenticated(e.getPlayer().getUniqueId()))e.setCancelled(true);}
    @EventHandler(priority=EventPriority.HIGHEST,ignoreCancelled=true) public void place(BlockPlaceEvent e){if(!isAuthenticated(e.getPlayer().getUniqueId()))e.setCancelled(true);}
    private void loadSessionHmacKey() throws IOException {
        Path keyFile=getDataFolder().toPath().resolve("session.key");
        Files.createDirectories(keyFile.getParent());
        if(Files.exists(keyFile)) {
            try {
                byte[] loaded=Base64.getDecoder().decode(Files.readString(keyFile).trim());
                if(loaded.length>=32) { sessionHmacKey=loaded; return; }
            } catch(IllegalArgumentException ignored) {
                getLogger().warning("Stored IP-session key is invalid; existing trusted sessions will be reset.");
            }
        }
        sessionHmacKey=new byte[32];
        RANDOM.nextBytes(sessionHmacKey);
        Files.writeString(keyFile,Base64.getEncoder().encodeToString(sessionHmacKey));
    }

    private String currentIpHash(Player player) {
        if(player.getAddress()==null || player.getAddress().getAddress()==null) return null;
        try {
            Mac mac=Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(sessionHmacKey,"HmacSHA256"));
            return Base64.getEncoder().encodeToString(mac.doFinal(player.getAddress().getAddress().getAddress()));
        } catch(Exception ex) {
            getLogger().warning("Could not calculate trusted IP-session fingerprint: "+ex.getClass().getSimpleName());
            return null;
        }
    }

    private boolean restoreIpSession(Player player,String accountKey) {
        if(!getConfig().getBoolean("ip-sessions.enabled",true)) return false;
        String stored=accounts.getString(accountKey+".trusted_ip_hash");
        if(stored==null || stored.isBlank()) return false;
        long expires=accounts.getLong(accountKey+".trusted_ip_expires_at",0L);
        String current=currentIpHash(player);
        boolean valid=current!=null && expires>System.currentTimeMillis()/1000L
            && MessageDigest.isEqual(stored.getBytes(java.nio.charset.StandardCharsets.UTF_8),current.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        if(valid) {
            authenticated.add(player.getUniqueId());
            deadlines.remove(player.getUniqueId());
            return true;
        }
        accounts.set(accountKey+".trusted_ip_hash",null);
        accounts.set(accountKey+".trusted_ip_expires_at",null);
        try { saveAccounts(); } catch(IOException ex) { getLogger().warning("Could not clear expired IP session: "+ex.getMessage()); }
        return false;
    }

    private void saveIpSession(Player player,String accountKey) throws IOException {
        if(!getConfig().getBoolean("ip-sessions.enabled",true)) return;
        String fingerprint=currentIpHash(player);
        if(fingerprint==null) return;
        long days=Math.max(1L,Math.min(365L,getConfig().getLong("ip-sessions.duration-days",7L)));
        long expires=System.currentTimeMillis()/1000L+days*24L*60L*60L;
        accounts.set(accountKey+".trusted_ip_hash",fingerprint);
        accounts.set(accountKey+".trusted_ip_expires_at",expires);
        saveAccounts();
    }

    private void sendHeader(Player p,String title){p.sendMessage(MINI.deserialize("<#B49AFF><bold>MORHOLLOW</bold></#B49AFF> <#858591>/</#858591> <#F1F1F5>"+title+"</#F1F1F5>"));}
    private void sendText(Player p,String message){p.sendMessage(MINI.deserialize(message));}
    private void checkTimeouts(){long now=System.currentTimeMillis();for(Player p:Bukkit.getOnlinePlayers()){if(!isAuthenticated(p.getUniqueId())&&now>=deadlines.getOrDefault(p.getUniqueId(),now+1))p.kick(Component.text("Время авторизации истекло. Зайди и введи /login."));}}
    private byte[] derive(char[] password,byte[] salt,int iterations)throws Exception{PBEKeySpec spec=new PBEKeySpec(password,salt,iterations,256);try{return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();}finally{spec.clearPassword();Arrays.fill(password,'\0');}}
    private void saveAccounts()throws IOException{Files.createDirectories(accountsFile.getParent());Path temp=accountsFile.resolveSibling("accounts.yml.tmp");accounts.save(temp.toFile());try{Files.move(temp,accountsFile,java.nio.file.StandardCopyOption.REPLACE_EXISTING,java.nio.file.StandardCopyOption.ATOMIC_MOVE);}catch(java.nio.file.AtomicMoveNotSupportedException e){Files.move(temp,accountsFile,java.nio.file.StandardCopyOption.REPLACE_EXISTING);}}
}
